"""The secret scan: action.yml, its config module, and the workflow that runs it.

The scan's config and ignore list come from the commit that is not being
judged, so the action's steps that act on them are executed here against a
real repository, not only read; scripts/ci/secret_scan_config.py is driven
in-process.
"""
import json
import os
import re
import runpy
import shlex
import subprocess
import sys
import tempfile
import tomllib
import types
from pathlib import Path

import pytest
import yaml
from _workflows import _action_bash, _named_run, _shipped_action_pin, _workflow

ROOT = Path(__file__).resolve().parents[1]
CONFIG_STEP = "Take the scan's config and ignore list from the trusted commit"
HISTORY_STEP, TREE_STEP = 'Scan the git history', 'Scan the working tree'
CANARY_STEP = 'Prove the scanner flags a planted canary'
MISSING_STEP = 'Name the previous tip a red scan could not read'
ACTION = yaml.load((ROOT / 'action.yml').read_text(encoding='utf-8'), Loader=yaml.BaseLoader)
# Shaped like gitleaks' default config: a global path list, a path-only rule allowlist,
# and a BitBake-style one that needs a path AND a line, which stays.
DEFAULT = r"""title = "default"
[allowlist]
description = "global"
paths = [
    '''go\.sum$''',
]
regexes = ['''^true$''']
stopwords = ["abcdefgh"]

[[rules]]
id = "github-pat"
[[rules.allowlists]]
paths = [
    '''README\.md$''',
]

[[rules]]
id = "generic-api-key"
[[rules.allowlists]]
condition = "AND"
paths = ['''\.bb$''']
regexes = ['''LICENSE''']
"""
STRIPPED = {'title': 'default', 'rules': [{'id': 'github-pat'}, {
    'id': 'generic-api-key', 'allowlists': [
        {'condition': 'AND', 'paths': [r'\.bb$'], 'regexes': ['LICENSE']}]}],
    'allowlist': {'description': 'global', 'regexes': ['^true$'], 'stopwords': ['abcdefgh']}}


MODULE = types.SimpleNamespace(**runpy.run_path(str(ROOT / 'scripts/ci/secret_scan_config.py')))


def _git(repo, *arguments):
    # A fixed identity, never the ambient one, and no detached maintenance racing a snapshot.
    config = ('-c', 'user.name=fixture', '-c', 'user.email=fixture@example.com', '-c',
              'commit.gpgsign=false', '-c', 'maintenance.auto=false', '-c', 'gc.auto=0')
    return subprocess.run(['git', '-C', str(repo), *config, *arguments], check=True,
                          capture_output=True, text=True).stdout


def _run_step(tmp, name, cwd, runner, gitleaks='', shell='', **env):
    if gitleaks:  # the stub takes the binary's place where the download step left it
        (runner / 'gitleaks').write_text(gitleaks, encoding='utf-8', newline='\n')
        (runner / 'gitleaks').chmod(0o755)
    script, bash_env = Path(tmp) / f'{name}.sh', Path(tmp) / f'{name}.bash'
    script.write_text(_named_run(ACTION['runs']['steps'], name), encoding='utf-8', newline='\n')
    # BASH_ENV makes the step's python3 this interpreter (the suite also runs on Windows).
    bash_env.write_text(f'python3() {{ {shlex.quote(sys.executable)} "$@"; }}\n{shell}',
                        encoding='utf-8', newline='\n')
    env = {**os.environ, 'RUNNER_TEMP': str(runner), 'BASH_ENV': str(bash_env),
           'SECRET_SCAN_ACTION_PATH': str(ROOT), **env}
    return subprocess.run([_action_bash(), '-e', str(script)], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=120)


def test_secrets_scans_full_history_from_a_trusted_config(tmp):
    workflow = _workflow('secrets.yml')
    events = workflow['on']
    assert set(events) == {'push', 'pull_request', 'schedule', 'workflow_dispatch'}
    assert events['push'] == {'branches': ['main']}, (
        'a scanner must see docs commits, so no paths filter may narrow the push')
    assert not (events['pull_request'] or events['workflow_dispatch'] or {}), (
        'the manual and pull request triggers stay unfiltered')
    steps = workflow['jobs']['gitleaks']['steps']
    checkout = f"actions/checkout@{_shipped_action_pin('actions/checkout')}"
    shipped = sorted(set(re.findall(r'\$\{?SECRET_SCAN_ACTION_PATH\}?/([\w./-]+)', str(ACTION))))
    into = '.secret-scan-action'  # the job runs a copy of each file the action reads from its path
    copy = f"mkdir {into}\ntar -c action.yml {' '.join(shipped)} | tar -x -C {into}\n"
    assert [steps[0]['uses'], steps[1]['run'], steps[2]] == [checkout, copy, {'uses': f'./{into}'}]
    steps = ACTION['runs']['steps']
    assert [step['name'] for step in steps][1:] == [CONFIG_STEP, HISTORY_STEP, TREE_STEP,
                                                    CANARY_STEP, MISSING_STEP]
    assert {step['shell'] for step in steps} == {'bash'}
    # Binary and default rules from one release, each checked against its digest.
    download = re.sub(r'\s*\\\n\s*', ' ', steps[0]['run'])
    fetched = re.findall(r'fetch (\S+) \S+/v(\d+\.\d+\.\d+)/', download)
    assert len(fetched) == 2 and len({release for _, release in fetched}) == 1, download
    assert all(f"  {name}' | sha256sum -c -\n" in download for name, _ in fetched), download
    assert steps[1]['env'] == {f'SECRET_SCAN_{key}': f'${{{{ github.{val} }}}}' for key, val in (
        ('ACTION_PATH', 'action_path'), ('EVENT_NAME', 'event_name'),
        ('BASE_SHA', 'event.pull_request.base.sha'), ('BEFORE_SHA', 'event.before'),
        ('DEFAULT_BRANCH', 'event.repository.default_branch'), ('REF', 'ref'))}
    assert steps[1]['id'] == 'trusted'
    assert not any('continue-on-error' in step for step in steps[2:])
    assert not any('||' in step['run'] for step in steps[2:4]), 'no fallback may weaken a scan'
    assert 'if' not in steps[2], 'the history scan runs only after every earlier step passed'
    # The tree scan and canary report after a red history scan, never without a trusted config.
    assert [step['if'] for step in steps[3:]] == [
        "${{ !cancelled() && steps.trusted.outcome == 'success' }}"] * 2 + [
        '${{ failure() && steps.trusted.outputs.missing }}']
    assert steps[5]['env'] == {'SECRET_SCAN_MISSING': '${{ steps.trusted.outputs.missing }}'}
    named = _run_step(tmp, MISSING_STEP, tmp, tmp, SECRET_SCAN_MISSING='e' * 40)
    assert (named.returncode, named.stdout[:9]) == (1, '::error::') and 'e' * 40 in named.stdout
    assert tomllib.loads((ROOT / '.gitleaks.toml').read_text(encoding='utf-8')) == {'extend': {
        'useDefault': True}}, 'the extend line IS the gate; a narrowing allowlist must fail this'


@pytest.mark.parametrize('state', [
    'tracked', 'file', 'dir', 'link', 'dangling', 'absent', 'no info', 'lost', 'refused'])
@pytest.mark.parametrize('leak', [True, False])
@pytest.mark.parametrize('step', [HISTORY_STEP, TREE_STEP])
def test_the_scan_steps_clear_the_judged_exemptions_and_report(tmp, step, leak, state):
    repo, outside = Path(tmp) / 'repo', Path(tmp) / 'outside'
    _git(tmp, 'init', '-q', '-b', 'main', *['--template='] * (state == 'no info'), str(repo))
    entries = ('-dash.txt', '.hidden', 'a.txt', 'sub', 'z.txt')
    judged = ('.gitleaksignore', 'sub/.gitleaksignore', '.git/info/attributes')  # one state
    planted = [f'{name}/kept' for name in judged] if state == 'dir' else judged if state in (
        'tracked', 'file', 'lost', 'refused') else ()
    for name in (*entries[:3], 'sub/x', entries[4], '../outside/.gitleaksignore', *planted):
        (repo / name).parent.mkdir(exist_ok=True)
        (repo / name).write_text('x\n', encoding='utf-8', newline='\n')
    targets = {'link': outside / '.gitleaksignore', 'dangling': outside / 'missing'}
    for link, target in [(repo / 'link', outside)] + [
            (repo / name, targets[state]) for name in judged if state in targets]:
        try:  # a symlinked entry is skipped; Windows without symlink rights makes none
            link.symlink_to(target, target_is_directory=target == outside)
        except OSError:
            pass
    if state == 'tracked':  # the top-level file committed as it is, sub's modified since
        _git(repo, 'add', '--', *judged[:2])
        _git(repo, 'commit', '-qm', 'tip')
        (repo / judged[1]).write_text('modified\n', encoding='utf-8', newline='\n')

    def tree():
        return {path: os.readlink(path) if path.is_symlink() else None if path.is_dir()
                else path.read_bytes() for root in (repo, outside) for top, dirs, files in
                os.walk(root) for path in (Path(top, name) for name in dirs + files)}
    before = tree()
    runner, record = Path(tmp) / 'runner-temp', Path(tmp) / 'record'
    copy_dir, report = runner / 'gitleaks-trusted', runner / 'secret-scan-report'
    for directory in (copy_dir, report, record):
        directory.mkdir(parents=True)
    # The stub records each call and reports as gitleaks does; a leaking run finds a leak in
    # history and a.txt, lost loses the aside, refused fails renaming attributes or sub's file.
    gitleaks = (
        '#!/usr/bin/env bash\n'
        '{ printf "%s\\t" "$@"; echo; } >> "$SECRET_SCAN_STUB_RECORD/argv"\n'
        'cat .git/info/attributes > "$SECRET_SCAN_STUB_RECORD/attributes"\n'
        'for f in .gitleaksignore "${@: -1}/.gitleaksignore"; do if [ -e "$f" ] || [ -L "$f" ]; '
        'then echo present; else echo absent; fi; done >> "$SECRET_SCAN_STUB_RECORD/ignore"\n'
        '[ "$SECRET_SCAN_STUB_STATE" != lost ] || rm -rf "$RUNNER_TEMP"/secret-scan-aside.*/*\n'
        'for a; do [ "$prev" = --report-path ] && report=$a; prev=$a; done\n'
        'case "$SECRET_SCAN_STUB_LEAK $1 ${@: -1}" in True\\ detect*) leak=history ;;'
        ' True*\\ a.txt) leak=a.txt ;; *) leak= ;; esac\n'
        'if [ -z "$leak" ]; then echo [] > "$report"; exit 0; fi\n'
        'echo "[{\\"File\\": \\"$leak\\"}]" > "$report"; exit 3\n')
    refuse = ('mv() { case "$2" in .git/info/attributes | sub/.gitleaksignore) return 1 ;; esac\n'
              'command mv "$@"; }\n') * (state == 'refused')
    result = _run_step(tmp, step, repo, runner, gitleaks, refuse, SECRET_SCAN_STUB_LEAK=str(leak),
                       SECRET_SCAN_STUB_RECORD=str(record), SECRET_SCAN_STUB_STATE=state)
    failed = 1 if state in ('lost', 'refused') else leak and (3 if step == HISTORY_STEP else 1)
    assert result.returncode == failed, (
        'a leak anywhere fails the step, as does a path it cannot move or put back', result.stderr)
    assert state == 'lost' or tree() == before and not [*runner.glob('secret-scan-aside.*')], (
        'each moved path is back, no target written, and nothing left aside')
    if state == 'refused':  # the step stopped at the refused rename, before its full scan
        return
    assert step == TREE_STEP or (record / 'attributes').read_text(encoding='utf-8') == '* diff\n', (
        'a plain diff attribute keeps a NUL-bearing blob in the scan; -diff '
        'and an unspecified attribute both hide it from git log -p')
    calls = [line.split('\t')[:-1]
             for line in (record / 'argv').read_text(encoding='utf-8').splitlines()]
    assert (record / 'ignore').read_text(encoding='utf-8').split() == ['absent'] * 2 * len(calls), (
        'no judged .gitleaksignore is left where gitleaks reads one')
    command = 'detect' if step == HISTORY_STEP else 'dir'
    for argv in calls:
        assert argv[:4] == [command, '--verbose', '--redact', '--ignore-gitleaks-allow'], argv
        assert argv[4] == '--config' and Path(argv[5]) == copy_dir / '.gitleaks.toml', argv
        assert argv[6] == '--gitleaks-ignore-path' and Path(argv[7]) == copy_dir, argv
    log_opts = '--full-history --all --diff-filter=uxdb --diff-merges=first-parent'
    if step == HISTORY_STEP:
        argv, = calls
        assert argv[8:12] == [f'--log-opts={log_opts}', '--report-format', 'json',
                              '--report-path'] and Path(argv[12]) == report / 'history.json', argv
        assert len(argv) == 13, 'the walk keeps type changes and merges'
        assert json.loads((report / 'history.json').read_text(encoding='utf-8')) == (
            [{'File': 'history'}] if leak else [])
        return
    # Every checked-out entry is scanned, after a leak too, but never git's own
    # metadata; `--` keeps a leading dash a path.
    assert sorted(argv[12:] for argv in calls) == [['--', name] for name in sorted(entries)], calls
    assert all(argv[8:11] == ['--report-format', 'json', '--report-path'] for argv in calls)
    parts = {Path(argv[11]) for argv in calls}
    assert len(parts) == len(calls), 'no entry overwrites another report'
    assert not any(repo in part.parents or part.parent == report for part in parts), (
        'a part report is neither scanned as the tree nor uploaded beside the merged one')
    assert json.loads((report / 'tree.json').read_text(encoding='utf-8')) == (
        [{'File': 'a.txt'}] if leak else [])


def test_a_tree_with_nothing_to_scan_reports_no_findings(tmp):
    repo, runner = Path(tmp) / 'repo', Path(tmp) / 'runner-temp'
    subprocess.run(['git', 'init', '-q', str(repo)], check=True, capture_output=True)
    (repo / '.gitleaksignore').write_text('kept\n', encoding='utf-8', newline='\n')
    (runner / 'secret-scan-report').mkdir(parents=True)
    result = _run_step(tmp, TREE_STEP, repo, runner,
                       '#!/usr/bin/env bash\necho "$@" >> "$RUNNER_TEMP/calls"\n')
    assert result.returncode == 0 and not (runner / 'calls').exists(), result.stderr
    assert json.loads((runner / 'secret-scan-report/tree.json').read_text(encoding='utf-8')) == []
    # A second run fails before any scan, its part-report directory taken, and puts it back.
    result = _run_step(tmp, TREE_STEP, repo, runner)
    assert result.returncode == 1 and (repo / '.gitleaksignore').read_bytes() == b'kept\n'


# Records each scan, numbered; the history scan reads `git log -p` as gitleaks does and finds
# the token only if it is there. The scan SECRET_SCAN_STUB_SCAN names answers as the test sets.
CANARY_STUB = (
    '#!/usr/bin/env bash\nk=$(($(cat count 2> /dev/null || echo 0) + 1)); echo $k > count\n'
    'printf "%s\\n" "$@" > "argv.$k"\n'
    'if [ "$1" = dir ]; then cat "${@: -1}/canary.env" > "canary.$k"; else\n'
    '  for a; do case $a in --log-opts=*) opts=${a#*=} ;; esac; done\n'
    '  if ! git -C "${@: -1}" log -p -U0 $opts > "log.$k" 2> "err.$k"; then  # as gitleaks does\n'
    '    [ -n "$SECRET_SCAN_STUB_QUIET" ] || sed "s/^/ERR [git] /" "err.$k"; exit 0; fi; fi\n'
    'if [ "$1" = "$SECRET_SCAN_STUB_SCAN" ]; then\n'
    '  printf "$SECRET_SCAN_STUB_OUT"; exit "$SECRET_SCAN_STUB_STATUS"; fi\n'
    'if [ "$1" = dir ] || grep -q xoxb- "log.$k"; then echo "RuleID: s"; exit 1; fi\n')


@pytest.mark.parametrize('scan', ['dir', 'detect'])
@pytest.mark.parametrize('output, status, passes', [
    ('RuleID:      slack-bot-token\n', 1, True), ('FTL unable to load gitleaks config\n', 1, False),
    ('Finding: RuleID: x\n', 1, False), ('RuleID: x\n', 2, False), ('', 0, False),
    ('RuleID: x\n', 0, False)])
def test_the_canary_step_passes_only_on_a_reported_finding(tmp, scan, output, status, passes):
    runner = Path(tmp) / 'runner-temp'
    runner.mkdir()
    result = _run_step(tmp, CANARY_STEP, tmp, runner, CANARY_STUB, SECRET_SCAN_STUB_SCAN=scan,
                       SECRET_SCAN_STUB_OUT=output, SECRET_SCAN_STUB_STATUS=str(status))
    assert (result.returncode == 0) == passes, (result.stdout, result.stderr)
    assert output in result.stdout, 'the scan output is printed whatever the verdict'
    assert passes or f'(exit {status})' in result.stderr and (
        'binary-marked' if scan == 'detect' else 'planted canary') in result.stderr
    calls = 5 if passes else 1 if scan == 'dir' else 3  # each canary runs once the last passed
    assert sorted(path.name for path in Path(tmp).glob('argv.*'))[-1] == f'argv.{calls}'
    trusted = runner / 'gitleaks-trusted'
    argv = (Path(tmp) / 'argv.1').read_text(encoding='utf-8').splitlines()
    assert argv[:5] == ['dir', '--verbose', '--redact', '--ignore-gitleaks-allow', '--config']
    assert Path(argv[5]) == trusted / '.gitleaks.toml' and argv[6] == '--gitleaks-ignore-path'
    assert Path(argv[7]) == trusted and Path(argv[8]) == runner / 'gitleaks-canary', argv
    assert len(argv) == 9, 'the canary writes no report over the real scans\' reports'
    canary = (Path(tmp) / 'canary.1').read_text(encoding='utf-8')
    # gitleaks 8.30.1's slack-bot-token rule, which the default rules carry.
    assert re.fullmatch(r'xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*\n', canary), canary
    assert canary.strip() not in (ROOT / 'action.yml').read_text(encoding='utf-8'), (
        'a contiguous token in the action would be flagged by its own scan')


def test_the_history_canaries_are_scanned_as_the_history_step_scans(tmp):
    repo, runner = Path(tmp) / 'repo', Path(tmp) / 'runner-temp'
    _git(tmp, 'init', '-q', str(repo))
    (runner / 'secret-scan-report').mkdir(parents=True)
    record = '#!/bin/bash\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/history"\necho [] > "${@: -1}"\n'
    assert _run_step(tmp, HISTORY_STEP, repo, runner, record).returncode == 0
    (runner / 'secret-scan-report/history.json').unlink()
    (hook := Path(tmp) / 'hooks/prepare-commit-msg').parent.mkdir()  # --no-verify runs it too
    hook.write_text('#!/bin/sh\nexit 1\n', encoding='utf-8', newline='\n')
    hook.chmod(0o755)  # a runner's identity, signing, hooks and info-less template:
    ambient = {'user.name': '', 'user.email': '', 'commit.gpgsign': 'true',
               'core.hooksPath': str(hook.parent), 'init.templateDir': str(hook.parent)}
    env = {f'GIT_CONFIG_{kind}_{i}': value for i, pair in enumerate(ambient.items())
           for kind, value in zip(('KEY', 'VALUE'), pair)} | {'GIT_CONFIG_COUNT': '5'}
    result = _run_step(tmp, CANARY_STEP, tmp, runner, CANARY_STUB, **env)
    assert result.returncode == 0, (result.stdout, result.stderr)
    canary, history = runner / 'gitleaks-canary-history', (runner / 'history').read_bytes()
    notes = b'--exclude=refs/notes/textconv/secret-scan-utf16 '
    for k, at in ((3, b'-history'), (4, b'-history-utf16')):  # the history step's flags, undrifted
        *argv, source = (Path(tmp) / f'argv.{k}').read_bytes().replace(notes, b'').splitlines()
        assert argv == [*history.splitlines()[:-4], b'--source'] and source.endswith(at)
    assert not any((runner / 'secret-scan-report').iterdir()), 'the reports hold real findings only'
    token = (Path(tmp) / 'canary.1').read_bytes()  # read raw by one scan, decoded by the next
    assert _git(canary, 'show', 'HEAD:.gitattributes') == 'payload.txt binary\n'
    assert [(Path(tmp) / f'log.{k}').read_bytes().count(token.strip()) for k in (3, 4)] == [1, 1]
    uncached = '-c diff.secret-scan-utf16.cachetextconv= log -p --branches -- utf16.txt'.split()
    assert token.decode().strip() in _git(f'{canary}-utf16', *uncached)
    (canary / '.git/info/attributes').unlink()
    assert 'Binary files' in _git(canary, 'log', '-p'), 'git reads the blob as binary unforced'
    result = _run_step(tmp, CANARY_STEP, tmp, Path(tempfile.mkdtemp(dir=tmp)), CANARY_STUB,
                       SECRET_SCAN_STUB_QUIET='1')  # gitleaks no longer logs a git error
    assert result.returncode == 1 and 'cannot tell an unread history' in result.stderr


NEEDLE_STUB = (  # gitleaks: a finding where its text holds the needle; git's error logged
    '#!/usr/bin/env bash\nfor a; do case $a in --log-opts=*) o=${a#*=} ;; esac\n'
    '  case $p in --report-path) r=$a ;; --source) s=$a ;; esac; p=$a; done; echo [] > "$r"\n'
    'if [ "$1" = dir ]; then grep -rqa needle -- "${@: -1}"; else git -C "${s:-.}" '
    'log -p -U0 $o 2> "$r.err" | grep -qa needle\n  f=$?; { echo "$SECRET_SCAN_STUB_LOST"; '
    'cat "$r.err"; } | sed "/./s/^/ERR [git] /" >&2; [ $f = 0 ]; fi\n'
    '[ $? != 0 ] || { echo [1] > "$r"; exit 1; }\n')


@pytest.mark.parametrize('codec, bom', [  # U+0100: NULs on both sides; U+0D0A: a CR LF pair
    ('utf-16-le', ''), ('utf-16-be', ''), ('utf-16-le', '\ufeff' + '\u0100' * 9 + '\u0d0a\n'),
    ('utf-16-be', '\ufeff' + '\u0100' * 9), ('utf-16-le', None)])
@pytest.mark.parametrize('step, report', [(HISTORY_STEP, 'history'), (TREE_STEP, 'tree')])
def test_a_scan_reads_utf16_and_fails_on_a_history_it_cannot_read(tmp, step, report, codec, bom):
    repo, runner = Path(tmp) / 'repo', Path(tmp) / 'runner-temp'
    _git(tmp, 'init', '-q', '-b', 'main', str(repo))
    (runner / 'secret-scan-report').mkdir(parents=True)
    found, name = bom is not None, '[x] #!.txt'  # globbing and comment characters, literally
    (repo / name).write_bytes(f'{bom or ""}x\nkey = {"needle" * found}\n'.encode(codec))
    _git(repo, 'add', '-A')
    _git(repo, 'update-index', '--add', '--cacheinfo', f'160000,{"2" * 40},module')
    _git(repo, 'commit', '-qm', 'add')
    (repo / '.gitattributes').write_text('* text eol=crlf working-tree-encoding=UTF-16LE\n')
    result = _run_step(tmp, step, repo, runner, NEEDLE_STUB, GIT_TRACE=str(runner / 'trace'),
                       SECRET_SCAN_STUB_LOST='fatal: unable to read 111' * (not found))
    assert step == TREE_STEP or not re.search(rb'run_command: .*utf16\.py\S* textconv', (
        runner / 'trace').read_bytes()), 'a large history holds too many blobs for a process each'
    assert result.returncode == (found or step == HISTORY_STEP), result.stderr
    assert json.loads((runner / f'secret-scan-report/{report}.json').read_bytes()) == [1] * found
    assert found or step == TREE_STEP or 'incomplete:\nERR [git] fatal: unable' in result.stderr


def test_the_trusted_config_step_reads_the_trusted_event_commit(tmp):
    origin, repo = Path(tmp) / 'origin', Path(tmp) / 'repo'  # origin serves by SHA what repo lacks
    origin.mkdir()
    _git(origin, 'init', '-q', '-b', 'main')
    tip_config = '[extend]\nuseDefault = true\n[allowlist]\ndescription = "tip"\n'

    def commit(config, message, ignore=None, at=origin):
        (at / '.gitleaks.toml').write_text(config, encoding='utf-8', newline='\n')
        (at / '.gitleaksignore').unlink(missing_ok=True)
        if ignore:
            (at / '.gitleaksignore').write_text(ignore, encoding='utf-8', newline='\n')
        _git(at, 'add', '-A')
        _git(at, 'commit', '-qm', message)
        return _git(at, 'rev-parse', 'HEAD').strip()

    tip = commit(tip_config, 'tip')
    head = 'the head exempts itself'
    judged = commit(f'[allowlist]\ndescription = "{head}"\n', 'head', ignore=f'{head}\n')
    _git(tmp, 'clone', '-q', str(origin), str(repo))
    lost = commit(tip_config.replace('tip', 'lost'), 'lost', 'lost\n')

    def run(before='', base='', event='push', default_branch='', ref=''):
        runner = Path(tempfile.mkdtemp(dir=tmp))
        (runner / 'gitleaks-default.toml').write_text(DEFAULT, encoding='utf-8', newline='\n')
        result = _run_step(tmp, CONFIG_STEP, repo, runner, SECRET_SCAN_ACTION_PATH=str(ROOT),
                           SECRET_SCAN_EVENT_NAME=event, SECRET_SCAN_BASE_SHA=base,
                           SECRET_SCAN_BEFORE_SHA=before, SECRET_SCAN_DEFAULT_BRANCH=default_branch,
                           SECRET_SCAN_REF=ref, GITHUB_OUTPUT=str(runner / 'out'))
        kept, stripped = runner / 'gitleaks-trusted', str(runner / 'gitleaks-default-stripped.toml')
        if result.returncode == 0:
            assert tomllib.loads(Path(stripped).read_text(encoding='utf-8')) == STRIPPED
            assert not any((runner / 'secret-scan-report').iterdir()), 'the report dir starts empty'
        return (result, *(f.read_text(encoding='utf-8') if f.exists() else '' for f in (
            kept / '.gitleaks.toml', kept / '.gitleaksignore', runner / 'out')), stripped)

    _git(repo, 'update-ref', 'refs/remotes/origin/main', tip)
    _git(repo, 'update-ref', 'refs/remotes/origin/trunk', 'HEAD')
    gone, made, pr, push = 'e' * 40, '0' * 40, 'pull_request', 'push'
    for event, sha, ref, branch, read in (  # on the default branch a gone tip is fetched by SHA
            (push, tip, 'trunk', 'trunk', 'tip'), (push, tip, 'topic', '', 'tip'),
            ('schedule', '', '', '', 'tip'), (pr, '', '', '', 'default'), (pr, tip, '', '', 'tip'),
            ('workflow_dispatch', '', '', 'trunk', head), (pr, 'HEAD', '', '', 'default'),
            (push, lost, 'topic', '', 'tip'), (push, made, 'topic', '', 'tip'),
            (push, gone, 'main', 'trunk', head), (push, gone, 'main', '', 'missing'),
            (push, gone, 'trunk', 'trunk', 'missing'), (push, made, 'main', '', 'default'),
            (push, lost, 'main', '', 'lost')):
        before = sha if event == push else judged  # a pull request trusts its base, never before
        result, config, ignore, out, stripped = run(before, sha, event, branch, 'refs/heads/' + ref)
        expect = {} if read == head else {'extend': {'path': stripped}}
        expect |= {'allowlist': {'description': read}} if read in ('tip', head, 'lost') else {}
        assert (tomllib.loads(config), ignore, out, result.returncode) == (expect, f'{read}\n' * (
            read in (head, 'lost')), f'missing={sha}\n' * (read == 'missing'), 0), result
        assert ('::warning::' in result.stdout, f"'{sha}' is not" in result.stdout) == (
            read == 'missing', sha in (gone, made, lost) and read not in ('default', 'lost'))
    for config_text in ('[extend]\npath = "x.toml"\n', '[extend]\nPath = "x.toml"\n'):
        result, config, *_ = run(before=commit(config_text, 'tip redirects', at=repo))
        assert result.returncode != 0 and 'sets [extend] path' in result.stderr, (
            f'trusted config {config_text!r} must refuse when it redirects')
        assert config == config_text, 'the refusal reads the trusted file before any rewrite'
    (repo / '.git/shallow').write_text(tip + '\n', encoding='utf-8', newline='\n')
    for result, *_, out, _ in (run(before=tip), run(before=gone, ref='refs/heads/main')):
        assert result.returncode != 0 and 'shallow' in result.stderr and not out


def test_stripping_refuses_a_default_config_it_cannot_prove(tmp):
    del tmp
    for broken in (DEFAULT.replace('[allowlist]', '[other]'),
                   DEFAULT + 'x = """\n[allowlist]\n"""\n',
                   DEFAULT.replace("paths = [\n    '''go", "pathz = [\n    '''go"),
                   DEFAULT + "[[rules]]\nid = 'x'\nallowlists = [{paths = ['y']}]\n"):
        with pytest.raises(MODULE.ConfigError):
            MODULE.strip_path_allowlists(broken)


@pytest.mark.parametrize('text, expected', [
    ('[extend]\nuseDefault = true\n', {'extend': {'path': 'C:\\run "x"\\s.toml'}}),
    ('[Extend]\nUseDefault = true # kept\n[allowlist]\nregexes = ["x"]\n',
     {'Extend': {'path': 'C:\\run "x"\\s.toml'}, 'allowlist': {'regexes': ['x']}}),
    ('[extend]\nuseDefault = false\n', None), ('[allowlist]\nregexes = ["x"]\n', None)])
def test_use_default_alone_is_pointed_at_the_stripped_rules(text, expected):
    rewritten = MODULE.point_at_stripped(text, 'C:\\run "x"\\s.toml')
    assert (tomllib.loads(rewritten) if expected else rewritten) == (expected or text)


@pytest.mark.parametrize('text', [
    '[extend]\nuseDefault = true\nUseDefault = true\n', '[extend]\nuseDefault = true\n[Extend]\n',
    '[extend]\nuseDefault = "true"\n', '[extend]\nuseDefault = true\nPath = ""\n',
    'extend = {useDefault = true}\n', 'extend.useDefault = true\n',
    '[extend]\n"useDefault" = true\n[other]\nuseDefault = true\n',
    'a = """\nuseDefault = true\n"""\n[extend]\nuseDefault = true\n',
    'a = """\nuseDefault = true\n"""\n[extend]\n"useDefault" = true\n'])
def test_a_use_default_rewrite_it_cannot_prove_refuses(text):
    with pytest.raises((MODULE.ConfigError, tomllib.TOMLDecodeError)):
        MODULE.point_at_stripped(text, '/stripped.toml')

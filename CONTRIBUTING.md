# Contributing to secret-scan

This repository ships a GitHub composite action, not a wheel or application.
Tests must exercise the real action steps and config module, with fakes only at
the external boundary (the downloaded gitleaks binary).

## Local setup

Use Python 3.14 or 3.15. Bash is required for action-step tests.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-test.txt
python -m pip install --require-hashes --only-binary=:all: -r requirements-lint.txt
```

On Windows, create the environment with `python -m venv .venv` and activate
`.venv\Scripts\Activate.ps1`. The action test uses Git Bash. The pinned
development tools (PyYAML, Ruff, and the `requirements-lint.txt` toolchain)
are development tools only; runtime modules must stay standard-library-only.

## Required checks

The `require-ci-aggregate` ruleset requires each CI context by name, as
claim's and pr-gate's do, so `tests.yml` has no aggregate job; no shell file
is tracked, so there is no shellcheck job.

The `gitleaks` job tests the proposed action on each pull request. A released
pin would test an older revision. The job copies `action.yml` and the scripts
it reads into `.secret-scan-action`. Freshness treats `uses: ./` as reading
every tracked file. A new pull request run checks out a merge commit that
already includes `main`. With `uses: ./`, even an unrelated edit on `main`
could fail a run already in progress or a rerun of an older merge commit.
The lint and type jobs name `setup.cfg` and `pyrightconfig.json` for the same
reader. When a run fails because `main` moved, push again: a re-run checks out
the same commit. A commit by the Actions bot, pushed to `main`, that rewrites
only `.github/test-times.json` does not count, because the freshness step in
`secrets.yml` lists it under `bot-paths`.

The commit-scope and freshness steps run in the `gitleaks` job of
`secrets.yml`: it is already a required context, and its checkout holds the
full history.

The coverage report uses the `ubuntu-latest-py3.15` cell. When
changing the label or the measured Python version, update the cell in
`.github/ci-thresholds.json`, `.github/workflows/tests.yml` and
`.github/workflows/test-ratchet-comment.yml` together. A new Python version also
goes in the `python` list of the test matrix in `tests.yml`. The label also keys
the run times in `.github/test-times.json`. Renaming it without moving the
timings would leave them under the old key.

Run these from the repository root with the virtual environment active:

```bash
python -m pytest -n auto tests/
python -m ruff check --select E9,F63,F7,F82 .
git ls-files "*.py" | xargs python -m pycodestyle --config=setup.cfg
git ls-files "*.py" | xargs pylint --rcfile=.pylintrc
pyright --project pyrightconfig.json --outputjson > /tmp/pyright-report.json
actionlint -color .github/workflows/*.yml
zizmor --no-progress action.yml .github/workflows/
git diff --check
```

pytest runs every `tests/test_*.py` module; `tests/conftest.py` gives each test
its private `tmp` directory and fails the run on a module that collects no test
or on any skipped test. Individual suites run the same way, for example
`python -m pytest tests/test_ci_secrets.py`. To check the pyright report
against `pyright-baseline.json` as CI does, run the `type_ratchet.py` command
in the [Local use](https://github.com/Nitjsefnie-Actions/type-ratchet#local-use)
section of `Nitjsefnie-Actions/type-ratchet`'s README, fetched at the commit
`types.yml` pins.
CI runs the same tests and Python lint on Linux, Windows, and macOS across both
supported Python versions. The separate workflow audit pins actionlint
(version and checksum in `actionlint.yml`) and zizmor — zizmor's version
lives in `requirements-zizmor.txt`, hash-verified at install time and updated
by Dependabot; its installation steps checksum-verify actionlint.
Zizmor can run offline locally; disclose that limitation when reporting results.

The Python lint and type gates run the tools pinned in
`requirements-lint.txt`, and the suites run on `requirements-test.txt`; both
are installed with `--require-hashes --only-binary=:all:`, as the workflows
do, and Dependabot proposes the version bumps. pycodestyle's line ceiling is the
tree's longest line — `setup.cfg` sets 100 columns — and its ignore list spells
out pycodestyle's defaults beside E402, which no tracked file triggers today.
pylint's checked in policy (`.pylintrc`) turns the style categories off; every
per-message disable in it names the real finding that forced it. The type gate
is the ratchet: pyright's error count is compared against
`pyright-baseline.json` and fails only when it rises. Fix the error instead
of editing the baseline; lower the baseline in the same commit as the fix it
records. Never raise the recorded number to admit a new error.

Use strict test-driven development: add a behavioral regression, run it RED for
the intended reason, implement the smallest fix, and run it GREEN. For scan
changes, plant a representative defect in the actual action file, prove the
control catches it, restore the correct code, and rerun the suite.

## Security boundaries

The action executes only code under its immutable `github.action_path`. It
reads its gitleaks config and ignore list from the commit the change is judged
against, never from the judged tree, and it never adds an error-swallowing
fallback to the scan step. Any change that weakens what the scan reports must
be proved by a test that plants the defect.

Use pinned action references and explicit least-privilege permissions in this
repository's own CI. Add new code paths to the deny-by-default `.gitignore` and
prove they are visible with `git check-ignore -q` (exit 1) and `git status`.
Seed representative junk when reopening directories and prove it stays ignored.

## Issues, pull requests, and commits

Use the shipped [issue form](.github/ISSUE_TEMPLATE/issue.md) and
[PR template](.github/PULL_REQUEST_TEMPLATE.md). Keep required sections, remove
inapplicable optional/conditional sections and instructions, report exact
commands/results, and put closing references only in Related Issues and Pull
Requests. The Footer is the final attribution line.

Every agent-authored commit carries the actual model's plain-name trailer:

```text
Co-Authored-By: GPT-6 Astra <noreply@openai.com>
```

Substitute the model that actually authored the work; omit effort or context
suffixes. Stage explicit paths, keep commits focused, and verify before
pushing. Commit subjects follow Conventional Commits (`type: summary`, with an
optional scope), and a workflow's `name:` under `.github/workflows/` is a
scope only with the `ci` type; take any other scope from the file or area the
commit is about.
Published action revisions are immutable commit SHAs; do not create mutable
release tags as a substitute for reviewable pins.

Releases are cut by the `release dispatch` workflow and follow semantic versioning: a breaking commit bumps the major
version, a `feat` commit the minor, and anything else the patch. `v*` tags
are permanent reviewability metadata naming reviewed states; consumer pins
stay full SHAs with `# vX.Y.Z` version comments. Dependabot is expected to
propose moving a consumer's pin — SHA and version comment together — when a
release is cut.

Follow the [Code of Conduct](CODE_OF_CONDUCT.md). Enforcement reports go privately
to Nitjsefnie at [zmatek.peter@gmail.com](mailto:zmatek.peter@gmail.com).

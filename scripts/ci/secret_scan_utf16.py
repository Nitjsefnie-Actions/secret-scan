#!/usr/bin/env python3
"""Decode the UTF-16 text whose raw bytes no rule matches, for the secret scan.

    secret_scan_utf16.py tree SOURCE MIRROR
    secret_scan_utf16.py history SCRATCH
    secret_scan_utf16.py textconv FILE
"""
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

DRIVER = 'secret-scan-utf16'
NOTES = f'refs/notes/textconv/{DRIVER}'


def decoded(data):
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return data.decode('utf-16', 'replace')
    if b'\0' not in data:
        return ''
    # No byte-order mark: ASCII in UTF-16 puts its NULs on one side of each pair.
    even, odd = data[0::2].count(0), data[1::2].count(0)
    if odd > 3 * even:
        return data.decode('utf-16-le', 'replace')
    if even > 3 * odd:
        return data.decode('utf-16-be', 'replace')
    return ''


def tree(source, mirror):
    Path(mirror).mkdir()
    for top, dirs, files in os.walk(source):
        if os.path.samefile(top, source):
            dirs[:] = [name for name in dirs if name != '.git']
            files = [name for name in files if name != '.git']
        for name in files:
            path = os.path.join(top, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            text = decoded(Path(path).read_bytes())
            if text:
                target = Path(mirror, os.path.relpath(path, source))
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding='utf-8', newline='')


def _blobs():
    listed = subprocess.run(['git', 'cat-file', '--batch-all-objects', '--unordered',  # pack order
                             '--batch-check=%(objecttype) %(objectname)'],
                            check=True, stdout=subprocess.PIPE).stdout
    blobs = [line[5:] for line in listed.splitlines() if line.startswith(b'blob ')]
    with tempfile.TemporaryFile() as names:
        names.write(b''.join(blob + b'\n' for blob in blobs))
        names.seek(0)
        with subprocess.Popen(['git', 'cat-file', '--batch'], stdin=names,
                              stdout=subprocess.PIPE) as batch:
            assert batch.stdout is not None
            for _ in blobs:  # an unreadable object has no size, so raises
                blob, _, size = batch.stdout.readline().split()
                yield blob, decoded(batch.stdout.read(int(size) + 1)[:-1])


def _repository(scratch, command):
    """Make scratch a repository of the commits git log --all finds here."""
    def ask(*arguments, **options):
        return subprocess.run(['git', *arguments], stdout=subprocess.PIPE, text=True,
                              **{'check': True, **options}).stdout.strip()
    form = ask('rev-parse', '--show-object-format')
    subprocess.run(['git', 'init', '-q', '--template=', f'--object-format={form}', scratch],
                   check=True)
    config = {f'diff.{DRIVER}.textconv': command, f'diff.{DRIVER}.cachetextconv': 'true',
              'mailmap.file': os.path.abspath('.mailmap'),  # a finding's author, link
              'remote.origin.url': ask('ls-remote', '--quiet', '--get-url', check=False,
                                       stderr=subprocess.DEVNULL)}
    for key, value in config.items():
        subprocess.run(['git', '-C', scratch, 'config', key, value], check=True)
    git = Path(scratch, '.git')
    (git / 'info').mkdir()
    # The driver gets the blob as stored: no judged attribute converts it first.
    (git / 'info/attributes').write_bytes(
        f'* diff={DRIVER} -text -working-tree-encoding -filter -ident\n'.encode())
    objects = os.path.abspath(ask('rev-parse', '--git-path', 'objects'))
    (git / 'objects/info/alternates').write_bytes(os.fsencode(objects) + b'\n')
    tips = ask('rev-list', '--no-walk', '--all').split()
    subprocess.run(['git', '-C', scratch, 'update-ref', '--stdin'], check=True, input=''.join(
        f'create refs/heads/{tip} {tip}\n' for tip in tips).encode())


def history(scratch):
    command = shlex.join([sys.executable, '-I', os.path.abspath(__file__), 'textconv'])
    _repository(scratch, command)
    # git's textconv cache, a note per blob under a commit naming the command, spares a process
    # per blob; one without still gets its own.
    notes, found = [], 0
    with subprocess.Popen(['git', '-C', scratch, 'fast-import', '--quiet'],
                          stdin=subprocess.PIPE) as cache:
        assert cache.stdin is not None
        cache.stdin.write(b'blob\nmark :1\ndata 0\n')
        for blob, text in _blobs():
            if text:
                found += 1
                data = text.encode('utf-8')
                cache.stdin.write(b'blob\nmark :%d\ndata %d\n%b\n' % (found + 1, len(data), data))
            # Two levels deep: fast-import searches a directory linearly.
            notes.append(b'M 100644 :%d %b/%b/%b\n' % (
                found + 1 if text else 1, blob[:2], blob[2:4], blob[4:]))
        cache.stdin.write(b'commit %b\ncommitter s <s> 0 +0000\ndata <<EOF\n%b\nEOF\n%b' % (
            NOTES.encode(), command.encode(), b''.join(notes)))
    if cache.returncode:
        raise SystemExit('git fast-import could not write the decoded text')
    if found:
        print(f'--exclude={NOTES}')  # no commit of the history


def textconv(path):
    sys.stdout.buffer.write(decoded(Path(path).read_bytes()).encode('utf-8'))


def main(argv):
    command, *arguments = argv
    {'tree': tree, 'history': history, 'textconv': textconv}[command](*arguments)


if __name__ == '__main__':
    main(sys.argv[1:])

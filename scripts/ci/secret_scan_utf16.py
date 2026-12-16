#!/usr/bin/env python3
"""Decode the UTF-16 text whose raw bytes no rule matches, for the secret scan.

    secret_scan_utf16.py tree SOURCE MIRROR
    secret_scan_utf16.py history ATTRIBUTES LOG_OPTION...
    secret_scan_utf16.py textconv FILE
"""
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

DRIVER = 'secret-scan-utf16'


def decoded(data):
    data = data.replace(b'\r\n', b'\n')  # undo a checkout's CR before each LF byte
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return data.decode('utf-16', 'replace')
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


def _added(log_options):
    raw = subprocess.run(['git', 'log', '--raw', '-z', '--no-abbrev', '--format=', *log_options],
                         check=True, stdout=subprocess.PIPE).stdout.split(b'\0')
    paths, i = {}, 0
    while i < len(raw):
        meta = raw[i].lstrip(b'\n').split()
        i += 1
        if meta[:1] and meta[0].startswith(b':'):
            count = 2 if meta[4][:1] in b'RC' else 1  # a rename's source too
            if meta[1] != b'160000':  # a submodule commit
                paths.setdefault(meta[3], set()).update(raw[i:i + count])
            i += count
    return paths


def _utf16_blobs(blobs):
    with tempfile.TemporaryFile() as names:
        names.write(b''.join(blob + b'\n' for blob in blobs))
        names.seek(0)
        with subprocess.Popen(['git', 'cat-file', '--batch'], stdin=names,
                              stdout=subprocess.PIPE) as batch:
            assert batch.stdout is not None
            for _ in blobs:  # an unreadable object has no size, so raises
                blob, _, size = batch.stdout.readline().split()
                if decoded(batch.stdout.read(int(size) + 1)[:-1]):
                    yield blob


def _pattern(path):
    glob = b'/' + b''.join(b'\\' + bytes([c]) if c in b'\\*?[' else bytes([c]) for c in path)
    quoted = b''.join(b'\\' + bytes([c]) if c in b'"\\' else b'\\%03o' % c
                      if c < 0x20 or c > 0x7e else bytes([c]) for c in glob)
    return b'"' + quoted + b'"'


def history(attributes, *log_options):
    added = _added(log_options)
    paths = sorted({path for blob in _utf16_blobs(sorted(added)) for path in added[blob]})
    if not paths:
        return
    # The driver gets the blob as stored: no judged attribute converts it first.
    want = {b'diff': DRIVER.encode()} | dict.fromkeys(
        [b'text', b'working-tree-encoding', b'filter', b'ident'], b'unset')
    Path(attributes).write_bytes(b''.join([b'* -diff\n'] + [_pattern(path) + b' ' + b' '.join(
        b'-' + key for key in list(want)[1:]) + b' diff=' + DRIVER.encode() + b'\n'
        for path in paths]))
    # A pattern missing its path would hide that path's text.
    check = subprocess.run(['git', 'check-attr', '-z', '--stdin', *map(bytes.decode, want)],
                           check=True, input=b''.join(path + b'\0' for path in paths),
                           stdout=subprocess.PIPE).stdout.split(b'\0')
    missed = {path for path, key, value in zip(check[0::3], check[1::3], check[2::3])
              if want[key] != value}
    if missed or len(check) != 3 * len(want) * len(paths) + 1:
        raise SystemExit(f'no textconv driver reaches {missed or "every path"}')
    print(shlex.join([sys.executable, '-I', os.path.abspath(__file__), 'textconv']))


def textconv(path):
    sys.stdout.buffer.write(decoded(Path(path).read_bytes()).encode('utf-8'))


def main(argv):
    command, *arguments = argv
    {'tree': tree, 'history': history, 'textconv': textconv}[command](*arguments)


if __name__ == '__main__':
    main(sys.argv[1:])

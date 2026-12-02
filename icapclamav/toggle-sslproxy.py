#!/usr/bin/env python3
"""Toggle only pre-positioned antivirus directives and validate before touching live config."""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

DIRECTIVE = 'Icap icap://127.0.0.1:1345,virus_scan,virus_scan,yes,yes,180,1024'
LINE = re.compile(r'^([ \t]*)(#\s*)?' + re.escape(DIRECTIVE) + r'([ \t]*)$', re.M)
ANY_AV = re.compile(r'^[ \t]*#?\s*Icap\s+icap://127\.0\.0\.1:1345(?:,|/|\s|$)', re.M)

def candidate(old, mode):
    matches = list(LINE.finditer(old))
    if len(matches) != 3 or len(list(ANY_AV.finditer(old))) != 3:
        raise ValueError('Expected exactly three predefined antivirus directives; refusing to edit custom configuration.')
    return LINE.sub(lambda m: m[1] + ('' if mode == 'enable' else '#') + DIRECTIVE + m[3], old)

def run(args, **kw):
    return subprocess.run(args, check=True, **kw)

def replace(path, data, original_stat):
    fd, name = tempfile.mkstemp(prefix='.sslproxy-icap-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data); f.flush()
            os.fchmod(f.fileno(), stat.S_IMODE(original_stat.st_mode))
            os.fchown(f.fileno(), original_stat.st_uid, original_stat.st_gid)
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name): os.unlink(name)

def main():
    path, mode, compose = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    if mode not in ('enable','disable') or path.is_symlink() or not path.is_file():
        raise ValueError('Invalid mode or configuration file.')
    st = path.stat()
    old = path.read_bytes()
    new = candidate(old.decode(), mode).encode()
    # Config test uses the actual running binary and its certificates, not a new image.
    validation = ['docker','exec','-i','sslproxy','sh','-c',
        'set -eu; t=$(mktemp /tmp/sslproxy-icap.XXXXXX); trap \'rm -f "$t"\' EXIT; cat > "$t"; sslproxy -Q -f "$t"']
    if old == new:
        print('Antivirus directives already in requested state; no configuration edit.')
        return
    run(validation, input=new, timeout=60)
    if path.read_bytes() != old:
        raise RuntimeError('SSLproxy configuration changed during validation; refusing to overwrite.')
    # Keep recovery copy out of Git and out of the Docker build context.
    with tempfile.NamedTemporaryFile(prefix='sslproxy-before-icap-', suffix='.conf', dir='/var/tmp', delete=False) as b:
        b.write(old); backup = b.name
    print('SSLproxy recovery copy:', backup, flush=True)
    recreate = ['docker','compose','-f',compose,'up','-d','--no-deps','--force-recreate','--wait','--wait-timeout','120','sslproxy']
    replace(path, new, st)
    try:
        run(recreate, timeout=180)
        mounted = run(['docker','exec','sslproxy','cat','/etc/sslproxy/sslproxy.conf'], stdout=subprocess.PIPE, timeout=20).stdout
        if mounted != new:
            raise RuntimeError('Recreated SSLproxy does not see the expected configuration.')
    except (Exception, KeyboardInterrupt):
        if path.read_bytes() == new:
            replace(path, old, st)
            print('Restored original SSLproxy configuration; recreating previous proxy.', file=sys.stderr, flush=True)
            try: run(recreate, timeout=180)
            except Exception: print('ERROR: rollback restart failed; use recovery copy ' + backup, file=sys.stderr)
        else:
            print('ERROR: concurrent edit detected; original config in ' + backup, file=sys.stderr)
        raise
    print('SSLproxy antivirus directives ' + ('enabled' if mode == 'enable' else 'disabled') + '. Verify traffic before production use.')

if __name__ == '__main__':
    try: main()
    except Exception as e:
        print('ERROR:', e, file=sys.stderr); sys.exit(1)


#!/usr/bin/env python3
"""Toggle ngfw_av antivirus directives and validate before touching live config."""

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


LINE = re.compile(
    r'^(?P<indent>[ \t]*)'
    r'(?P<comment>#[ \t]*)?'
    r'(?P<directive>Icap[ \t]+icap://[^,\s]+,[^\r\n]*)'
    r'(?=\r?$)',
    re.M | re.I
)


def candidate(old, mode):
    if mode not in ('enable', 'disable'):
        raise ValueError('Invalid antivirus toggle mode.')

    count = 0

    def toggle(m):
        nonlocal count

        fields = m['directive'].split(None, 1)[1].split(',')

        # Match ngfw_av in the REQMOD or RESPMOD service fields.
        if 'ngfw_av' not in [f.strip() for f in fields[1:3]]:
            return m[0]

        count += 1

        # Preserve lines already in the requested state.
        if (mode == 'disable') == bool(m['comment']):
            return m[0]

        return (
            m['indent']
            + ('#' if mode == 'disable' else '')
            + m['directive']
        )

    new = LINE.sub(toggle, old)

    if not count:
        raise ValueError('No ngfw_av ICAP directives found.')

    return new


def run(args, **kw):
    return subprocess.run(args, check=True, **kw)


def replace(path, data, original_stat):
    fd, name = tempfile.mkstemp(
        prefix='.sslproxy-icap-',
        dir=path.parent
    )

    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()

            os.fchmod(
                f.fileno(),
                stat.S_IMODE(original_stat.st_mode)
            )

            os.fchown(
                f.fileno(),
                original_stat.st_uid,
                original_stat.st_gid
            )

            os.fsync(f.fileno())

        os.replace(name, path)

    finally:
        if os.path.exists(name):
            os.unlink(name)


def main():
    path, mode, compose = (
        Path(sys.argv[1]),
        sys.argv[2],
        sys.argv[3]
    )

    if (
        mode not in ('enable', 'disable')
        or path.is_symlink()
        or not path.is_file()
    ):
        raise ValueError('Invalid mode or configuration file.')

    st = path.stat()
    old = path.read_bytes()
    new = candidate(old.decode(), mode).encode()

    # Validate using the running binary and existing certificates.
    validation = [
        'docker', 'exec', '-i', 'sslproxy', 'sh', '-c',
        'set -eu; '
        't=$(mktemp /tmp/sslproxy-icap.XXXXXX); '
        'trap \'rm -f "$t"\' EXIT; '
        'cat > "$t"; '
        'sslproxy -Q -f "$t"'
    ]

    if old == new:
        print(
            'Antivirus directives already in requested state; '
            'no configuration edit.'
        )
        return

    run(validation, input=new, timeout=60)

    if path.read_bytes() != old:
        raise RuntimeError(
            'SSLproxy configuration changed during validation; '
            'refusing to overwrite.'
        )

    # Keep recovery copy out of Git and Docker build context.
    with tempfile.NamedTemporaryFile(
        prefix='sslproxy-before-icap-',
        suffix='.conf',
        dir='/var/tmp',
        delete=False
    ) as b:
        b.write(old)
        backup = b.name

    print('SSLproxy recovery copy:', backup, flush=True)

    recreate = [
        'docker', 'compose', '-f', compose,
        'up', '-d',
        '--no-deps',
        '--force-recreate',
        '--wait',
        '--wait-timeout', '120',
        'sslproxy'
    ]

    replace(path, new, st)

    try:
        run(recreate, timeout=180)

        mounted = run(
            [
                'docker', 'exec', 'sslproxy',
                'cat', '/etc/sslproxy/sslproxy.conf'
            ],
            stdout=subprocess.PIPE,
            timeout=20
        ).stdout

        if mounted != new:
            raise RuntimeError(
                'Recreated SSLproxy does not see '
                'the expected configuration.'
            )

    except (Exception, KeyboardInterrupt):

        if path.read_bytes() == new:
            replace(path, old, st)

            print(
                'Restored original SSLproxy configuration; '
                'recreating previous proxy.',
                file=sys.stderr,
                flush=True
            )

            try:
                run(recreate, timeout=180)

            except Exception:
                print(
                    'ERROR: rollback restart failed; '
                    'use recovery copy ' + backup,
                    file=sys.stderr
                )

        else:
            print(
                'ERROR: concurrent edit detected; '
                'original config in ' + backup,
                file=sys.stderr
            )

        raise

    print(
        'SSLproxy antivirus directives '
        + ('enabled' if mode == 'enable' else 'disabled')
        + '. Verify traffic before production use.'
    )


if __name__ == '__main__':
    try:
        main()

    except Exception as e:
        print('ERROR:', e, file=sys.stderr)
        sys.exit(1)

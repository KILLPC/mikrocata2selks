#!/usr/bin/env python3
"""Validate and publish the Antiphishing rules and their two datasets together."""
import base64
import binascii
import fcntl
import ipaddress
import os
from pathlib import Path
import shutil
import sys
import tempfile

DATASETS = ("phishing.lst", "phishing_ips.lst")
RULES = "antiphishing.rules"
APPLY_LOCK = Path("/run/lock/mikrocata2selks-applyruleset.lock")


def validate_bundle(stage):
    rule_text = (stage / RULES).read_text(encoding="utf-8")
    if not all("load " + name in rule_text for name in DATASETS):
        raise ValueError("Antiphishing rules do not reference the expected datasets")
    for name in DATASETS:
        count = 0
        with (stage / name).open("rb") as handle:
            for lineno, raw in enumerate(handle, 1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    if name == "phishing.lst":
                        if not base64.b64decode(line, validate=True):
                            raise ValueError("empty decoded domain")
                    else:
                        ipaddress.IPv4Address(line.decode("ascii"))
                except (ValueError, UnicodeError, binascii.Error) as exc:
                    raise ValueError(f"{name}: malformed entry at line {lineno}") from exc
                count += 1
        if not count:
            raise ValueError(f"{name}: empty dataset")


def publish_bundle(stage, suri, icap, lock_path=APPLY_LOCK):
    """Stage backups and replacements on each destination filesystem.

    Publish the source rule last; serialize with the existing apply transaction.
    Roll back all completed replacements on an ordinary write failure.
    """
    validate_bundle(stage)
    suri.mkdir(parents=True, exist_ok=True)
    icap.mkdir(parents=True, exist_ok=True)
    targets = [(stage / name, directory / name)
               for directory in (suri, icap) for name in DATASETS]
    targets.append((stage / RULES, suri / RULES))
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix=".antiphishing-", dir=suri) as s, \
             tempfile.TemporaryDirectory(prefix=".antiphishing-", dir=icap) as i:
            staged = []
            for source, target in targets:
                directory = Path(s if target.parent == suri else i)
                replacement = directory / (target.name + ".new")
                backup = directory / (target.name + ".old")
                shutil.copyfile(source, replacement)
                replacement.chmod(0o644)
                existed = target.exists()
                if existed:
                    shutil.copy2(target, backup)
                staged.append((replacement, target, backup, existed))
            completed = []
            try:
                for replacement, target, backup, existed in staged:
                    os.replace(replacement, target)
                    completed.append((target, backup, existed))
            except Exception:
                for target, backup, existed in reversed(completed):
                    if existed:
                        os.replace(backup, target)
                    else:
                        target.unlink()
                raise


if __name__ == "__main__":
    try:
        if len(sys.argv) != 4:
            raise ValueError("usage: antiphishing_datasets.py STAGE SURICATA_RULES ICAP_RULES")
        publish_bundle(*(Path(arg) for arg in sys.argv[1:]))
    except (OSError, ValueError) as exc:
        print(f"Antiphishing bundle not published: {exc}", file=sys.stderr)
        sys.exit(1)

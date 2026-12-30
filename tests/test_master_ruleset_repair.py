"""Offline regression fixtures; no Docker, real feeds, root, or reload."""
import base64
import fcntl
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
RULE_DIR = ROOT / "suricata/rules-data"


def load(name):
    spec = importlib.util.spec_from_file_location(name, RULE_DIR / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bundle = load("antiphishing_datasets")
apply = load("apply_rulesets")


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.stage, self.suri, self.icap = (root / p for p in ("stage", "suri", "icap"))
        self.lock = root / "lock"
        self.stage.mkdir()
        (self.stage / bundle.RULES).write_text(
            'alert dns any any -> any any (dataset:isset,phishing_domains,type string,load phishing.lst; sid:1;)\n'
            'alert ip any any -> any any (dataset:isset,phishing_ips,type ipv4,load phishing_ips.lst; sid:2;)\n'
        )
        (self.stage / "phishing.lst").write_bytes(base64.b64encode(b"example.test") + b"\n")
        (self.stage / "phishing_ips.lst").write_text("192.0.2.1\n")

    def publish(self):
        bundle.publish_bundle(self.stage, self.suri, self.icap, self.lock)

    def test_publish_both_engines(self):
        self.publish()
        for directory in (self.suri, self.icap):
            for filename in bundle.DATASETS:
                self.assertEqual((directory / filename).read_bytes(), (self.stage / filename).read_bytes())
                self.assertEqual((directory / filename).stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.suri / bundle.RULES).read_bytes(), (self.stage / bundle.RULES).read_bytes())

    def test_missing_dataset_never_publishes(self):
        self.publish()
        old = (self.suri / "phishing.lst").read_bytes()
        (self.stage / "phishing_ips.lst").unlink()
        with self.assertRaises(FileNotFoundError):
            self.publish()
        self.assertEqual((self.suri / "phishing.lst").read_bytes(), old)

    def test_malformed_dataset_rejected(self):
        for name, value in (("phishing.lst", b"<html>"), ("phishing_ips.lst", b"999.0.0.1"), ("phishing.lst", b"\n")):
            with self.subTest(name=name, value=value):
                file = self.stage / name
                old = file.read_bytes()
                file.write_bytes(value)
                with self.assertRaises(ValueError):
                    self.publish()
                self.assertFalse(self.suri.exists())
                file.write_bytes(old)

    def test_lock_blocks_concurrent_apply(self):
        with self.lock.open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.publish()
        self.assertFalse((self.suri / bundle.RULES).exists())

    def test_rollback_after_partial_publish(self):
        self.publish()
        before = {p: p.read_bytes() for d in (self.suri, self.icap) for p in d.iterdir()}
        (self.stage / "phishing_ips.lst").write_text("198.51.100.1\n")
        replace = os.replace
        def fail_once(src, dest):
            if dest == self.icap / "phishing_ips.lst" and str(src).endswith(".new"):
                raise OSError("simulated failure")
            return replace(src, dest)
        with patch.object(bundle.os, "replace", side_effect=fail_once):
            with self.assertRaises(OSError):
                self.publish()
        self.assertEqual({p: p.read_bytes() for p in before}, before)

    def test_enabled_missing_and_commented_allowed(self):
        for suffix, directory in ((".suricata", self.suri), (".icapsuricata", self.icap)):
            yaml = f"rule-files:\n  - antiphishing{suffix}.rules\n"
            with self.assertRaisesRegex(RuntimeError, "phishing.lst"):
                apply.validate_antiphishing_datasets(yaml, directory, suffix)
            apply.validate_antiphishing_datasets(yaml.replace("  -", "  #-"), directory, suffix)
        self.publish()
        apply.validate_antiphishing_datasets(
            "rule-files:\n  - antiphishing.suricata.rules\n", self.suri, ".suricata")

    def test_disabled_yaml_preserved(self):
        original = "rule-files:\n  #- antiphishing.rules\n  #- emerging-info.rules\n"
        new, _ = apply.update_yaml_rule_files(original, ["antiphishing.rules", "emerging-info.rules"], ".suricata")
        self.assertEqual(new, original)


class InstallerTests(unittest.TestCase):
    def test_background_launch_uses_named_unit_and_correct_path(self):
        script = (ROOT / "easyinstall.sh").read_text()
        start = script.index("start_initial_ruleset_download() {")
        end = script.index("\ninstall_mikrocata_suricata() {", start)
        harness = script[start:end] + """
PATH_GIT_MIKROCATA=/test/repo
systemctl() { return 1; }
systemd-run() { printf 'ARG:%s\\n' "$@"; }
start_initial_ruleset_download
"""
        out = subprocess.check_output(["bash", "-c", harness], text=True)
        for arg in ("--unit=mikrocata-initial-ruleset", "--property=Type=exec",
                    "--property=WorkingDirectory=/test/repo/suricata/rules-data",
                    "/test/repo/suricata/rules-data/downloadv2.sh"):
            self.assertIn("ARG:" + arg, out)
        # When already running, no second systemd-run call.
        out = subprocess.check_output(["bash", "-c", harness.replace("systemctl() { return 1; }", "systemctl() { return 0; }")], text=True)
        self.assertNotIn("ARG:", out)

    def test_downloader_invalid_arguments(self):
        result = subprocess.run(["bash", str(RULE_DIR / "downloadv2.sh"), "invalid"], capture_output=True)
        self.assertEqual(result.returncode, 64)

    def test_urlhaus_not_in_curl_argv(self):
        script = (RULE_DIR / "downloadv2.sh").read_text()
        body = script[script.index("download_urlhaus() {"):script.index("# Download all required Antiphishing")]
        with tempfile.TemporaryDirectory() as d:
            key = Path(d) / "key"
            key.write_text("test-only-token\n")
            key.chmod(0o600)
            # Fake stat ownership for non-root fixture, and capture arguments and stdin.
            harness = body.replace("/etc/mikrocata2selks/urlhaus-auth.key", str(key)) + """
wd=/test
stat() { echo 0:600; }
download_file() { printf 'ARG:%s\\n' "$@"; cat; }
download_urlhaus
"""
            out = subprocess.check_output(["bash", "-c", harness], text=True)
            self.assertIn("ARG:--config\nARG:-", out)
            self.assertIn("/exports/test-only-token/urlhaus_ids_suricata.rules", out)
            self.assertFalse(any("test-only-token" in line for line in out.splitlines() if line.startswith("ARG:")))


if __name__ == "__main__":
    unittest.main()

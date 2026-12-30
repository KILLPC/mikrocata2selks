"""Offline installer certificate provisioning regressions (no Docker/root)."""
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

INSTALLER = Path(__file__).resolve().parents[1] / "easyinstall.sh"
REQUIRED = ("utmca.key", "utmca.crt", "leaf.key")
GENERATOR = """openssl genrsa -out utmca.key 2048
openssl req -new -x509 -days 3650 -config ca.cnf -key utmca.key -out utmca.crt
openssl genrsa -out leaf.key 2048
"""
CONFIG = """[req]
distinguished_name = dn
prompt = no
x509_extensions = ca_ext
[dn]
CN = Offline test CA
[ca_ext]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
"""


@unittest.skipUnless(shutil.which("openssl") and shutil.which("flock"), "requires openssl and flock")
class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cert_dir = self.root / "icapsuricata/sslproxy/cert_cache"
        self.cert_dir.mkdir(parents=True)
        self.generator = self.cert_dir / "create.sh"
        self.generator.write_text(GENERATOR)
        (self.cert_dir / "ca.cnf").write_text(CONFIG)
        installer = INSTALLER.read_text()
        start = installer.index("provision_sslproxy_certificates() (")
        end = installer.index("\nrun_docker_containers() {", start)
        self.function = installer[start:end]

    def provision(self):
        return subprocess.run(
            ["bash", "-c", self.function + "\nPATH_GIT_MIKROCATA=$1\nprovision_sslproxy_certificates",
             "test-installer", str(self.root)],
            text=True, capture_output=True, timeout=30,
        )

    def assert_no_stage(self):
        self.assertEqual(list(self.cert_dir.glob(".cert-stage.*")), [])

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fresh_generates_real_certificates(self):
        self.assert_success(self.provision())
        for name in REQUIRED:
            self.assertGreater((self.cert_dir / name).stat().st_size, 0)
        for name in ("utmca.key", "leaf.key"):
            self.assertEqual(stat.S_IMODE((self.cert_dir / name).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.cert_dir / "utmca.crt").stat().st_mode), 0o644)
        self.assert_no_stage()

    def test_existing_set_never_calls_generator(self):
        self.assert_success(self.provision())
        original = {name: (self.cert_dir / name).read_bytes() for name in REQUIRED}
        self.generator.write_text("exit 99\n")
        result = self.provision()
        self.assert_success(result)
        self.assertIn("Using existing", result.stdout)
        self.assertEqual(original, {name: (self.cert_dir / name).read_bytes() for name in REQUIRED})
        self.assert_no_stage()

    def test_partial_set_refused(self):
        key = self.cert_dir / "utmca.key"
        key.write_bytes(b"existing-key")
        result = self.provision()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(key.read_bytes(), b"existing-key")
        self.assertFalse((self.cert_dir / "utmca.crt").exists())
        self.assertFalse((self.cert_dir / "leaf.key").exists())
        self.assert_no_stage()

    def test_empty_file_refused(self):
        (self.cert_dir / "utmca.crt").touch()
        result = self.provision()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.cert_dir / "utmca.crt").stat().st_size, 0)
        self.assert_no_stage()

    def test_generation_failure_leaves_no_outputs(self):
        self.generator.write_text("printf partial > utmca.key\nexit 9\n")
        result = self.provision()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(all(not (self.cert_dir / name).exists() for name in REQUIRED))
        self.assert_no_stage()

    def test_missing_output_refused(self):
        self.generator.write_text("openssl genrsa -out utmca.key 2048\n")
        result = self.provision()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(all(not (self.cert_dir / name).exists() for name in REQUIRED))
        self.assert_no_stage()

    def test_existing_dangling_symlink_refused(self):
        link = self.cert_dir / "utmca.key"
        link.symlink_to(self.root / "absent")
        result = self.provision()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(link.is_symlink())
        self.assert_no_stage()

    def test_publish_conflict_preserves_external_file_and_rolls_back(self):
        # Emulate an external writer that creates a destination during generation.
        self.generator.write_text(GENERATOR + "printf external > ../utmca.crt\n")
        result = self.provision()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.cert_dir / "utmca.crt").read_bytes(), b"external")
        self.assertFalse((self.cert_dir / "utmca.key").exists())
        self.assertFalse((self.cert_dir / "leaf.key").exists())
        self.assert_no_stage()

    def test_missing_config_refused(self):
        (self.cert_dir / "ca.cnf").unlink()
        result = self.provision()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(all(not (self.cert_dir / name).exists() for name in REQUIRED))

    def test_invoked_before_sslproxy_start_only(self):
        installer = INSTALLER.read_text()
        start = installer.index("# Handle SSLProxy Container")
        end = installer.index("#Handle DNSPROXY Container", start)
        branch = installer[start:end]
        self.assertIn('if [[ "$install_sslproxy" =~ ^[Yy]$ ]]; then', branch)
        self.assertLess(branch.index("provision_sslproxy_certificates || return 1"),
                        branch.index('docker compose -f "$SSLPROXY_COMPOSE" up'))


if __name__ == "__main__":
    unittest.main()

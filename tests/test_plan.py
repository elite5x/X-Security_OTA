import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from tools.package import FILES
from tools.plan import plan, verified_previous


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in FILES.values():
            (self.root / name).write_bytes(b'fixture')

    def test_noop_and_monotonic_version_without_mutating_previous(self):
        previous = plan(self.root, None, 8, bootstrap_version=26)['manifest']
        before = json.dumps(previous, sort_keys=True)
        self.assertEqual('no-change', plan(self.root, previous, 8)['status'])
        (self.root / 'rules.yar').write_bytes(b'changed')
        self.assertEqual(27, plan(self.root, previous, 8)['manifest']['defVersion'])
        self.assertEqual(before, json.dumps(previous, sort_keys=True))

    def test_first_version_not_guessed(self):
        with self.assertRaises(ValueError):
            plan(self.root, None, 8)

    @unittest.skipUnless(shutil.which('openssl'), 'requires real OpenSSL')
    def test_real_binary_detached_signature_and_tamper(self):
        # Ephemeral TEST key only; no real feed is signed.
        key, pub = self.root / 'test-key', self.root / 'test-public'
        m, sig = self.root / 'manifest', self.root / 'sig'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt',
                        'rsa_keygen_bits:2048', '-out', str(key)], check=True, capture_output=True)
        subprocess.run(['openssl', 'pkey', '-in', str(key), '-pubout', '-out', str(pub)],
                       check=True, capture_output=True)
        m.write_text(json.dumps(plan(self.root, None, 8, bootstrap_version=26)['manifest']))
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(key),
                        '-out', str(sig), str(m)], check=True, capture_output=True)
        self.assertEqual(26, verified_previous(m, sig, pub)['defVersion'])
        saved = m.read_bytes()
        m.write_bytes(saved + b' ')
        with self.assertRaises(subprocess.CalledProcessError):
            verified_previous(m, sig, pub)
        self.assertEqual(saved + b' ', m.read_bytes())

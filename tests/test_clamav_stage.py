from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from tools.clamav_stage import stage


class StageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'daily.cvd'
        self.source.write_bytes(b'not a real CVD; subprocess is mocked')
        self.target = self.root / 'stage'

    def test_verification_failure_never_unpacks(self):
        calls = []
        def run(cmd, **kwargs):
            calls.append(cmd)
            raise subprocess.CalledProcessError(1, cmd)
        with self.assertRaises(subprocess.CalledProcessError):
            stage(self.source, self.target, run)
        self.assertEqual(1, len(calls))
        self.assertEqual('--info', calls[0][1])
        self.assertFalse(self.target.exists())

    def test_verification_before_unpack_and_inventory(self):
        calls = []
        def run(cmd, **kwargs):
            calls.append(cmd)
            if len(calls) == 2:
                for name in ('daily.ndb', 'daily.hsb', 'daily.ldb'):
                    (Path(kwargs['cwd']) / name).write_bytes(b'data')
            return SimpleNamespace(stdout='Version: fixture\nVerification OK.\n')
        report = stage(self.source, self.target, run)
        self.assertEqual('--info', calls[0][1])
        self.assertTrue(calls[1][1].startswith('--unpack='))
        self.assertEqual({'daily.hsb': True, 'daily.ldb': False, 'daily.ndb': True},
                         {f['name']: f['candidateType'] for f in report['extractedFiles']})
        self.assertEqual(64, len(report['sha256']))

    def test_unpack_failure_quarantined(self):
        def run(cmd, **kwargs):
            if '--info' not in cmd:
                raise subprocess.CalledProcessError(1, cmd)
            return SimpleNamespace(stdout='OK')
        with self.assertRaises(subprocess.CalledProcessError):
            stage(self.source, self.target, run)
        self.assertTrue((self.target / 'REJECTED').exists())

    def test_cld_not_assumed_verified(self):
        path = self.root / 'daily.cld'
        path.write_bytes(b'fixture')
        with self.assertRaises(ValueError):
            stage(path, self.target)

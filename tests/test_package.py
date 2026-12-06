import hashlib
from pathlib import Path
import tempfile
import unittest
from tools.package import build, check_url, content_id, FILES, MIB


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in FILES.values():
            (self.root / name).write_bytes(b"fixture\n")

    def build(self):
        return build(self.root, 2, 8, "defs-2-0123456789ab")

    def test_contract_and_exact_bytes(self):
        result = self.build()
        self.assertEqual(1, result['schemaVersion'])
        self.assertEqual(set(FILES), {f['kind'] for f in result['files']})
        for f in result['files']:
            self.assertEqual(8, f['sizeBytes'])
            self.assertEqual(hashlib.sha256(b'fixture\n').hexdigest(), f['sha256'])

    def test_no_change_identity_ignores_timestamp(self):
        before = content_id(self.root)
        (self.root / 'provenance.json').write_text('{"downloadedAt":"tomorrow"}')
        self.assertEqual(before, content_id(self.root))
        (self.root / 'rules.yar').write_bytes(b'changed')
        self.assertNotEqual(before, content_id(self.root))

    def test_versions(self):
        for version in (True, 0, -1, 2147483648):
            with self.subTest(version=version), self.assertRaises(ValueError):
                build(self.root, version, 8, 'defs-2-0123456789ab')

    def test_url_policy(self):
        for url in ('http://github.com/a', 'https://github.com.evil/a',
                    'https://user@github.com/a', 'https://github.com:444/a',
                    'https://127.0.0.1/a', 'https://evil.com/a'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                check_url(url)
        check_url('https://github.com:443/a')

    def test_missing_empty_symlink(self):
        path = self.root / 'rules.yar'
        path.write_bytes(b'')
        with self.assertRaises(ValueError):
            self.build()
        path.unlink()
        with self.assertRaises(ValueError):
            self.build()
        path.symlink_to(self.root / 'hashes.hsb')
        with self.assertRaises(ValueError):
            self.build()

    def test_size_boundaries(self):
        def resize(name, size):
            with (self.root / name).open('wb') as f:
                f.truncate(size)
        resize('rules.yar', 8*MIB)
        self.build()
        resize('rules.yar', 8*MIB+1)
        with self.assertRaises(ValueError):
            self.build()
        resize('rules.yar', 1)
        resize('signatures.ndb', 24*MIB+1)
        with self.assertRaises(ValueError):
            self.build()
        resize('signatures.ndb', 24*MIB)
        resize('hashes.hsb', 8*MIB)
        with self.assertRaises(ValueError):
            self.build()
        resize('hashes.hsb', 8*MIB-1)
        self.build()

    def test_mutable_tag_rejected(self):
        with self.assertRaises(ValueError):
            build(self.root, 2, 8, 'latest')


if __name__ == '__main__':
    unittest.main()

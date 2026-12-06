from pathlib import Path
import tempfile
import unittest
import zipfile
from tools.acquire import extract_zip, EXPANSION_LIMIT


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.archive = self.root / 'test.zip'

    def test_good_archive(self):
        with zipfile.ZipFile(self.archive, 'w') as z:
            z.writestr('full/rules.yar', 'data, never code')
        extract_zip(self.archive, self.root / 'out')
        self.assertEqual('data, never code', (self.root / 'out/full/rules.yar').read_text())

    def test_unsafe_names_rejected_before_any_extraction(self):
        for name in ('../escape', '/absolute', 'x/../../escape', 'x\\escape', 'C:escape'):
            with self.subTest(name=name):
                with zipfile.ZipFile(self.archive, 'w') as z:
                    z.writestr('safe', 'ok')
                    z.writestr(name, 'bad')
                with self.assertRaises(ValueError):
                    extract_zip(self.archive, self.root / 'out')
                self.assertFalse((self.root / 'out').exists())

    def test_symlink_rejected(self):
        info = zipfile.ZipInfo('link')
        info.external_attr = 0o120777 << 16
        with zipfile.ZipFile(self.archive, 'w') as z:
            z.writestr(info, '/escape')
        with self.assertRaises(ValueError):
            extract_zip(self.archive, self.root / 'out')

    def test_expansion_budget(self):
        with zipfile.ZipFile(self.archive, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr('bomb', b'0' * (EXPANSION_LIMIT + 1))
        with self.assertRaises(ValueError):
            extract_zip(self.archive, self.root / 'out')

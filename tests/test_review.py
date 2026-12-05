import copy
import json
from pathlib import Path
import tempfile
import unittest
from tools.acquire import CLIENT_SHA
from tools.manifest import validate
from tools.package import FILES
from tools.plan import plan
from tools.review import inventory, review


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = self.root / 'candidate'
        self.data.mkdir()
        for name in FILES.values():
            (self.data / name).write_bytes(b'synthetic test fixture')
        self.files = inventory(self.data)
        self.acquisition = dict(status='evaluation-only', clientCommit=CLIENT_SHA, candidateFiles=self.files, blockers=[])
        self.parser = dict(clientCommit=CLIENT_SHA, failures='', files=self.files)
        self.licenses = dict(files=self.files, approved=True, reviewer='TEST ONLY', rules=['synthetic'])

    def run_review(self, **kwargs):
        args = dict(candidate=self.data, acquisition=self.acquisition, parser=self.parser,
                    destination=self.root / 'review', minimum=8,
                    bootstrap_version=26, license_review=self.licenses)
        args.update(kwargs)
        return review(**args)

    def test_ready_is_still_unsigned_and_not_authorized(self):
        result = self.run_review()
        self.assertEqual('unsigned-human-review', result['status'])
        self.assertFalse(result['publicationAuthorized'])
        self.assertTrue((self.root / 'review/definitions.unsigned.json').exists())
        self.assertFalse((self.root / 'review/definitions.json.sig').exists())

    def test_missing_review_blocks_payload_export(self):
        result = self.run_review(license_review=None)
        self.assertEqual('blocked', result['status'])
        self.assertFalse((self.root / 'review/rules.yar').exists())
        self.assertTrue((self.root / 'review/review.json').exists())

    def test_stale_parser_evidence_blocked(self):
        (self.data / 'rules.yar').write_bytes(b'changed after qualification')
        result = self.run_review()
        self.assertIn('missing, stale or failing parser evidence', result['blockers'])

    def test_cannot_overwrite_previous_review(self):
        self.run_review()
        before = (self.root / 'review/review.json').read_bytes()
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertEqual(before, (self.root / 'review/review.json').read_bytes())

    def test_noop_exports_no_payload_or_manifest(self):
        previous = plan(self.data, None, 8, 26)['manifest']
        result = self.run_review(previous=previous)
        self.assertEqual('no-change', result['plan']['status'])
        self.assertFalse((self.root / 'review/definitions.unsigned.json').exists())
        self.assertFalse((self.root / 'review/rules.yar').exists())

    def test_incomplete_acquisition_cannot_pass(self):
        self.acquisition['status'] = 'failed'
        self.assertIn('acquisition incomplete or failed', self.run_review()['blockers'])

    def test_export_failure_leaves_no_partial_destination(self):
        from unittest.mock import patch
        with patch('tools.review.shutil.copyfile', side_effect=OSError('injected disk error')):
            with self.assertRaises(OSError):
                self.run_review()
        self.assertFalse((self.root / 'review').exists())
        self.assertEqual([], list(self.root.glob('.review-*')))

    def test_stale_acquisition_evidence_blocked(self):
        self.acquisition['candidateFiles'] = []
        self.assertIn('acquisition evidence does not match candidate bytes', self.run_review()['blockers'])

    def test_manifest_strict_rejections(self):
        good = plan(self.data, None, 8, 26)['manifest']
        validate(good)
        for mutate in (lambda m: m.update(schemaVersion=True),
                       lambda m: m['files'].append(m['files'][0]),
                       lambda m: m['files'][0].update(sha256='A'*64),
                       lambda m: m['files'][0].update(sizeBytes=True),
                       lambda m: m['files'][0].update(url='http://github.com/x')):
            bad = copy.deepcopy(good)
            mutate(bad)
            with self.assertRaises(ValueError):
                validate(bad)

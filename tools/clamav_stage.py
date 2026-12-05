"""Stage local official CVDs acquired by FreshClam/cvdupdate; no network access.

sigtool --info validates CVD integrity/signature before --unpack. Reject CLD
until its verification path has been integration-tested (do not equate it to CVD).
Never executes extracted content. Does not produce a publishable package.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess


def stage(source, target, run=subprocess.run):
    source, target = Path(source).resolve(), Path(target)
    if source.suffix.lower() != '.cvd' or not source.is_file():
        raise ValueError('only signed CVD accepted; CLD verification not qualified')
    if target.exists():
        raise ValueError('output must be a new directory')
    # Pin local bytes against replacement between verification and extraction.
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    info = run(['sigtool', '--info', str(source)], check=True, capture_output=True, text=True)
    target.mkdir(parents=True)
    report = dict(sourceName=source.name, sha256=before,
                  processedAt=datetime.now(timezone.utc).isoformat(),
                  verification='sigtool --info exit 0', sourceInfo=info.stdout,
                  extractedFiles=[], status='verified-container-not-parser-qualified')
    try:
        if hashlib.sha256(source.read_bytes()).hexdigest() != before:
            raise ValueError('source changed after verification')
        run(['sigtool', '--unpack=' + str(source)], cwd=str(target.resolve()),
            check=True, capture_output=True, text=True)
        if hashlib.sha256(source.read_bytes()).hexdigest() != before:
            raise ValueError('source changed during unpack')
        for p in sorted(target.rglob('*')):
            if p.is_symlink():
                raise ValueError('symlink in extracted database')
            if p.is_file():
                report['extractedFiles'].append(dict(
                    name=str(p.relative_to(target)), sizeBytes=p.stat().st_size,
                    sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                    candidateType=p.suffix in ('.ndb', '.hsb')))
        if not report['extractedFiles']:
            raise ValueError('empty extraction')
        return report
    except Exception:
        # Quarantine output in-place; no consumer may treat it as qualified.
        (target / 'REJECTED').write_text('Verification/unpack failed. Do not publish.\n')
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source', type=Path)
    p.add_argument('target', type=Path)
    args = p.parse_args()
    report = stage(args.source, args.target)
    (args.target / 'container-provenance.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()

"""Build an atomic, UNSIGNED human-review bundle. Never signs or publishes.

Evidence is recorded, not trusted as authorization: parser reports and license
reviews require independent provenance review. No file named definitions.json.sig
is created. Even a ready review bundle is not a deployable release.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from tools.acquire import CLIENT_SHA
from tools.package import FILES
from tools.plan import plan, verified_previous


def inventory(directory):
    result = []
    for kind, name in FILES.items():
        path = Path(directory) / name
        if not path.is_file() or path.is_symlink():
            continue
        result.append(dict(kind=kind, name=name, sizeBytes=path.stat().st_size,
                           sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    return result


def review(candidate, acquisition, parser, destination, minimum, previous=None,
           bootstrap_version=None, license_review=None):
    candidate, destination = Path(candidate), Path(destination)
    if destination.exists():
        raise ValueError('review destination already exists; never clobber')
    files = inventory(candidate)
    blockers = []
    if len(files) != len(FILES):
        blockers.append('missing candidate assets')
    if acquisition.get('status') != 'evaluation-only':
        blockers.append('acquisition incomplete or failed')
    blockers.extend(acquisition.get('blockers', []))
    if acquisition.get('candidateFiles') != files:
        blockers.append('acquisition evidence does not match candidate bytes')
    if acquisition.get('clientCommit') != CLIENT_SHA:
        blockers.append('acquisition client commit mismatch')
    if (parser.get('clientCommit') != CLIENT_SHA or parser.get('failures') != ''
            or parser.get('files') != files):
        blockers.append('missing, stale or failing parser evidence')
    if (not license_review or license_review.get('files') != files
            or license_review.get('approved') is not True
            or not license_review.get('reviewer') or not license_review.get('rules')):
        blockers.append('missing digest-bound rule-level license/semantic review')
    # Licenses/semantic reports are required but cannot independently enable signing.
    plan_result = None
    try:
        plan_result = plan(candidate, previous, minimum, bootstrap_version)
    except (ValueError, OSError, KeyError) as error:
        blockers.append(str(error))
    result = dict(status='blocked' if blockers else 'unsigned-human-review',
                  publicationAuthorized=False, files=files, blockers=blockers,
                  plan=plan_result)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix='.review-', dir=destination.parent))
    try:
        (temporary / 'review.json').write_text(json.dumps(result, indent=2) + '\n')
        for name, value in (('acquisition.json', acquisition), ('parser.json', parser),
                            ('license-review.json', license_review)):
            if value is not None:
                (temporary / name).write_text(json.dumps(value, indent=2) + '\n')
        # Blocked bundles contain reports only, never deployable payloads/manifest.
        if not blockers and plan_result['status'] != 'no-change':
            for entry in files:
                shutil.copyfile(candidate / entry['name'], temporary / entry['name'])
            if inventory(temporary) != files:
                raise ValueError('candidate bytes changed during review snapshot')
            (temporary / 'definitions.unsigned.json').write_text(
                json.dumps(plan_result['manifest'], sort_keys=True, separators=(',', ':')) + '\n')
        os.rename(temporary, destination)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--evaluation', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--min-app', type=int, required=True)
    p.add_argument('--bootstrap-version', type=int)
    p.add_argument('--previous', type=Path)
    p.add_argument('--signature', type=Path)
    p.add_argument('--public-key', type=Path)
    args = p.parse_args()
    previous = None
    if any((args.previous, args.signature, args.public_key)):
        if not all((args.previous, args.signature, args.public_key)):
            p.error('previous manifest, signature and pinned public key required together')
        previous = verified_previous(args.previous, args.signature, args.public_key)
    def load(name):
        path = args.evaluation / name
        return json.loads(path.read_bytes()) if path.is_file() else {}
    result = review(args.evaluation / 'candidate', load('acquisition.json'),
                    load('parser-qualification.json'), args.output, args.min_app,
                    previous, args.bootstrap_version, load('license-review.json'))
    print(json.dumps({'status': result['status'], 'blockers': result['blockers']}))
    if result['blockers']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()

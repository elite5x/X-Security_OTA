"""Plan unsigned candidate versions from an authenticated last-good manifest.

Does not sign, publish or modify last-good state. Test keys are never acceptable
production configuration. Caller must pin a trusted public key, not one delivered
with the manifest.
"""
import json
from pathlib import Path
import subprocess
from tools.package import build


def verified_previous(manifest, signature, public_key):
    manifest, signature, public_key = map(Path, (manifest, signature, public_key))
    if manifest.stat().st_size > 256 * 1024 or signature.stat().st_size > 256 * 1024:
        raise ValueError('metadata exceeds client cap')
    # The existing release tooling uses RSA-SHA256 with a binary detached sig.
    # Ed25519 is intentionally not silently mapped onto this RSA-only planner.
    subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(public_key),
                    '-signature', str(signature), str(manifest)],
                   check=True, capture_output=True)
    previous = json.loads(manifest.read_bytes())  # parse AFTER signature verification
    if (previous.get('schemaVersion') != 1 or type(previous.get('defVersion')) is not int
            or not 0 < previous['defVersion'] <= 2147483647):
        raise ValueError('invalid previous manifest version')
    return previous


def plan(directory, previous, minimum, bootstrap_version=None):
    if previous is None:
        if bootstrap_version is None:
            raise ValueError('first version requires explicit reviewed bootstrap version')
        version = bootstrap_version
    else:
        version = previous['defVersion']
    # Tag and version do not participate in content equality.
    candidate = build(directory, version, minimum, f'defs-{version}-000000000000')
    if previous is not None:
        def identity(files):
            return sorted((f['kind'], f['sha256'], f['sizeBytes']) for f in files)
        if (identity(candidate['files']) == identity(previous['files'])
                and minimum == previous['minAppVersionCode']):
            return {'status': 'no-change', 'manifest': None}
        version += 1
    from tools.package import content_id
    candidate = build(directory, version, minimum, f'defs-{version}-{content_id(directory)[:12]}')
    return {'status': 'unsigned-review-required', 'manifest': candidate}

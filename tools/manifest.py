"""Strict server-side validation of the Android schema v1 feed contract."""
import re
from tools.package import FILES, MIB, check_url


def validate(manifest):
    if not isinstance(manifest, dict) or type(manifest.get('schemaVersion')) is not int or manifest['schemaVersion'] != 1:
        raise ValueError('schemaVersion must be integer 1')
    for field, minimum in (('defVersion', 1), ('minAppVersionCode', 0)):
        if type(manifest.get(field)) is not int or not minimum <= manifest[field] <= 2147483647:
            raise ValueError(f'invalid {field}')
    files = manifest.get('files')
    if not isinstance(files, list) or not files or len(files) > len(FILES):
        raise ValueError('invalid files array')
    seen, total = set(), 0
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError('file must be object')
        kind = entry.get('kind')
        if not isinstance(kind, str) or kind not in FILES or kind in seen:
            raise ValueError('unknown or duplicate kind')
        seen.add(kind)
        if entry.get('name') != FILES[kind]:
            raise ValueError('unexpected canonical asset name')
        url = entry.get('url')
        if not isinstance(url, str):
            raise ValueError('invalid URL')
        check_url(url)
        digest = entry.get('sha256')
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ValueError('invalid sha256')
        size = entry.get('sizeBytes')
        limit = (8 if kind == 'YARA' else 24) * MIB
        if type(size) is not int or not 0 < size <= limit:
            raise ValueError('invalid asset size')
        total += size
    if total > 32 * MIB:
        raise ValueError('total size exceeds client cap')
    return manifest

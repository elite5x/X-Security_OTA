"""Offline, unsigned candidate builder. Never downloads, signs or publishes.

Input files must already have passed the pinned Android parsers. This tool is
only the byte/URL/size gate, NOT a replacement for those parsers or licensing.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

MIB = 1024 * 1024
FILES = {"YARA": "rules.yar", "CLAM_AV": "signatures.ndb", "CLAM_HASHES": "hashes.hsb"}
HOSTS = frozenset({"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"})


def check_url(url, hosts=HOSTS):
    p = urlsplit(url)
    if (p.scheme != "https" or not p.hostname or p.hostname.lower().rstrip(".") not in hosts
            or p.username is not None or p.password is not None or p.port not in (None, 443)):
        raise ValueError("URL violates HTTPS/host/port policy")
    return url


def build(directory, version, minimum, tag):
    if type(version) is not int or not 0 < version <= 2147483647:
        raise ValueError("defVersion must be a positive Android Int")
    if type(minimum) is not int or not 0 <= minimum <= 2147483647:
        raise ValueError("minAppVersionCode must be a non-negative Android Int")
    if not re.fullmatch(r"defs-[1-9][0-9]*-[0-9a-f]{12}", tag):
        raise ValueError("immutable versioned tag required")
    files = []
    total = 0
    for kind, name in FILES.items():
        path = Path(directory) / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"missing or symlink input: {name}")
        size = path.stat().st_size
        limit = 8 * MIB if kind == "YARA" else 24 * MIB
        if not 0 < size <= limit:
            raise ValueError(f"{name}: size outside client limit {limit}")
        total += size
        files.append(dict(kind=kind, name=name,
                          url=check_url(f"https://github.com/elite5x/X-Security_OTA/releases/download/{tag}/{name}"),
                          sizeBytes=size, sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    if total > 32 * MIB:
        raise ValueError("total exceeds 32 MiB")
    return dict(schemaVersion=1, defVersion=version, minAppVersionCode=minimum, files=files)


def content_id(directory):
    # Content only: acquisition timestamps never create a new package.
    h = hashlib.sha256()
    for name in FILES.values():
        h.update(name.encode() + b"\0")
        h.update(hashlib.sha256((Path(directory) / name).read_bytes()).digest())
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--version", type=int, required=True)
    p.add_argument("--min-app", type=int, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    identity = content_id(args.directory)
    manifest = build(args.directory, args.version, args.min_app, f"defs-{args.version}-{identity[:12]}")
    # Exclusive creation: never mutate an existing candidate's signed bytes.
    with args.output.open("xb") as out:
        out.write((json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode())
    print(json.dumps({"contentId": identity, "status": "unsigned-unapproved-candidate"}))


if __name__ == "__main__":
    main()

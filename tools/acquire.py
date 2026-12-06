"""Acquire unsigned evaluation inputs only. No signing/publishing or state promotion."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import urllib.request
import zipfile
from tools.clamav_stage import stage

CLIENT_SHA = '16b3ee35a403dc9a1c9722c3d82178a7b36a218c'
FORGE_TAG = '20261129'
ARCHIVE_LIMIT = 32 * 1024 * 1024
EXPANSION_LIMIT = 64 * 1024 * 1024


def extract_zip(archive, destination):
    destination = Path(destination)
    if destination.exists():
        raise ValueError('fresh extraction directory required')
    with zipfile.ZipFile(archive) as z:
        members = z.infolist()
        if len(members) > 10000 or sum(i.file_size for i in members) > EXPANSION_LIMIT:
            raise ValueError('archive expansion budget exceeded')
        names = set()
        for i in members:
            p = PurePosixPath(i.filename)
            mode = (i.external_attr >> 16) & 0o170000
            if (p.is_absolute() or '..' in p.parts or '\\' in i.filename
                    or ':' in i.filename or mode not in (0, 0o100000, 0o040000)
                    or i.filename in names or i.flag_bits & 1):
                raise ValueError('unsafe archive member')
            names.add(i.filename)
        destination.mkdir(parents=True)
        for i in members:
            target = destination.joinpath(*PurePosixPath(i.filename).parts)
            if i.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, target.open('xb') as out:
                remaining = i.file_size
                while remaining:
                    chunk = src.read(min(65536, remaining))
                    if not chunk:
                        raise ValueError('truncated ZIP member')
                    out.write(chunk)
                    remaining -= len(chunk)


def forge_download(target):
    # Resolve a fixed release, never latest. Download DATA, never upstream scripts.
    api = f'https://api.github.com/repos/YARAHQ/yara-forge/releases/tags/{FORGE_TAG}'
    with urllib.request.urlopen(api, timeout=60) as r:
        release = json.load(r)
    asset = next(a for a in release['assets'] if a['name'] == 'yara-forge-rules-full.zip')
    expected = f'https://github.com/YARAHQ/yara-forge/releases/download/{FORGE_TAG}/yara-forge-rules-full.zip'
    if asset['browser_download_url'] != expected or not 0 < asset['size'] <= ARCHIVE_LIMIT:
        raise ValueError('unexpected Forge asset')
    # GitHub controls release download redirects; these bytes remain untrusted data.
    with urllib.request.urlopen(expected, timeout=120) as r, target.open('xb') as out:
        size = 0
        while True:
            chunk = r.read(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > ARCHIVE_LIMIT:
                raise ValueError('Forge archive too large')
            out.write(chunk)
    if size != asset['size']:
        raise ValueError('Forge asset length mismatch')
    return dict(tag=FORGE_TAG, assetId=asset['id'], sizeBytes=size,
                sha256=hashlib.sha256(target.read_bytes()).hexdigest(), url=expected)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    state, out = args.state.resolve(), args.output.resolve()
    if out.exists():
        raise ValueError('new output directory required')
    state.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True)
    # FreshClam persists only its own databases/CDIFF state outside Git.
    # Disable scripted CLDs: this pipeline qualifies signed CVD containers only.
    config = out / 'freshclam.conf'
    config.write_text(f'DatabaseDirectory {state}\nDatabaseMirror database.clamav.net\n'
                      'ScriptedUpdates no\nTestDatabases yes\nBytecode no\n')
    report = dict(clientCommit=CLIENT_SHA, startedAt=datetime.now(timezone.utc).isoformat(),
                  status='evaluation-only', containers=[], exclusions=[], blockers=[])
    try:
        subprocess.run(['freshclam', '--config-file=' + str(config)], check=True)
        report['synchronizedAt'] = datetime.now(timezone.utc).isoformat()
        report['freshclamVersion'] = subprocess.check_output(['freshclam', '--version'], text=True).strip()
        report['sigtoolVersion'] = subprocess.check_output(['sigtool', '--version'], text=True).strip()
        candidate = out / 'candidate'
        candidate.mkdir()
        for name in ('main', 'daily'):
            source = state / (name + '.cvd')
            inventory = stage(source, out / name)
            report['containers'].append(inventory)
            for f in inventory['extractedFiles']:
                path = out / name / f['name']
                if path.suffix not in ('.ndb', '.hsb'):
                    report['exclusions'].append(dict(container=name, **f))
                    continue
                dest = candidate / ('signatures.ndb' if path.suffix == '.ndb' else 'hashes.hsb')
                if dest.exists() and dest.stat().st_size + path.stat().st_size + 1 > 24 * 1024 * 1024:
                    raise ValueError('combined ClamAV file exceeds client limit; no truncation allowed')
                if path.stat().st_size + 1 > 24 * 1024 * 1024:
                    raise ValueError('ClamAV file exceeds client limit; no truncation allowed')
                with dest.open('ab') as writer, path.open('rb') as reader:
                    shutil.copyfileobj(reader, writer)
                    writer.write(b'\n')
        report['forge'] = forge_download(out / 'forge-full.zip')
        extract_zip(out / 'forge-full.zip', out / 'forge-full')
        # Never infer per-rule licenses from Forge's own project LICENSE.
        report['blockers'].append('Full requires reviewed per-rule licenses/provenance and semantic audit; no fallback')
        yara = list((out / 'forge-full').rglob('*.yar')) + list((out / 'forge-full').rglob('*.yara'))
        if len(yara) != 1:
            raise ValueError('unexpected Full package layout; explicit review required')
        if not 0 < yara[0].stat().st_size <= 8 * 1024 * 1024:
            raise ValueError('Full exceeds YARA parser size limit; no Core fallback')
        shutil.copyfile(yara[0], candidate / 'rules.yar')
    except Exception as error:
        report['status'] = 'failed'
        report['error'] = str(error)
        raise
    finally:
        report['finishedAt'] = datetime.now(timezone.utc).isoformat()
        from tools.review import inventory
        report['candidateFiles'] = inventory(out / 'candidate')
        (out / 'acquisition.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()

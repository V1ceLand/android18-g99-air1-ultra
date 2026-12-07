"""Read-only validation of exported historical files against their SHA256 manifest."""
import hashlib
import json
import pathlib

root = pathlib.Path(__file__).resolve().parents[1]
rows = json.loads((root / 'metadata/export-manifest.json').read_text(encoding='utf-8'))
for row in rows:
    path = root / row['path']
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual != row['published_sha256']:
        raise SystemExit('SHA256 mismatch: ' + row['path'])
print('Verified', len(rows), 'exported files; no device access.')

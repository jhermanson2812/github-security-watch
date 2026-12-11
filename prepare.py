"""Resolve latest two stable releases, then fetch their source snapshots only."""
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

repo = os.environ['TARGET_REPOSITORY'].strip()
if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
    raise SystemExit('Invalid owner/repository input')

headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'security-watch/0.1'}
releases = []
for page in range(1, 21):
    url = f'https://api.github.com/repos/{repo}/releases?per_page=100&page={page}'
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
        batch = json.load(r)
    releases.extend(batch)
    if len(batch) < 100:
        break
else:
    raise SystemExit('Too many releases: pagination limit exceeded')
stable = [r for r in releases if not r['draft'] and not r['prerelease'] and r.get('published_at') and r.get('tag_name')]
stable.sort(key=lambda r: r['published_at'], reverse=True)
if len(stable) < 2:
    raise SystemExit('Need at least two stable published releases')
new, old = stable[:2]
Path('results').mkdir(exist_ok=True)
meta = {'repository': repo, 'old_tag': old['tag_name'], 'new_tag': new['tag_name'],
        'old_published': old['published_at'], 'new_published': new['published_at']}
Path('results/release.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')
for name, tag in [('old', old['tag_name']), ('new', new['tag_name'])]:
    print('Retrieving', repo, tag, flush=True)
    # No submodules, LFS downloads, package install or build scripts.
    subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', 'clone', '--quiet', '--depth', '1',
                    '--single-branch', '--branch', tag, '--no-checkout',
                    f'https://github.com/{repo}.git', f'snapshots/{name}'], check=True, timeout=240)
    subprocess.run(['git', '-C', f'snapshots/{name}', '-c', 'core.hooksPath=/dev/null',
                    '-c', 'filter.lfs.smudge=', '-c', 'filter.lfs.required=false',
                    'checkout', '--quiet', tag], check=True, timeout=240)
    sha = subprocess.check_output(['git', '-C', f'snapshots/{name}', 'rev-parse', 'HEAD'], text=True).strip()
    meta[name + '_commit'] = sha
Path('results/release.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')

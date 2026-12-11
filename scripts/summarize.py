"""Report tool status honestly; never convert scan completion into a safety approval."""
import json
from pathlib import Path
r = Path('results'); r.mkdir(exist_ok=True)
meta = json.loads((r/'release.json').read_text()) if (r/'release.json').exists() else {}
lines = ['# Security screening (not an installation approval)', '',
         f"Repository: `{meta.get('repository', 'unknown')}`  ",
         f"Stable releases: `{meta.get('old_tag','?')}` → `{meta.get('new_tag','?')}`", '',
         '| Scanner | Old version | New version |', '|---|---|---|']
all_ok = True
for tool in ('semgrep', 'osv'):
    row = []
    for version in ('old', 'new'):
        prefix = f'{tool}_{version}'
        exit_path = r/f'{prefix}.exit'
        code = exit_path.read_text().strip() if exit_path.exists() else 'not run'
        output = r/f'{prefix}.json'
        parseable = False
        if output.exists() and output.stat().st_size:
            try:
                json.loads(output.read_text(encoding='utf-8'))
                parseable = True
            except (ValueError, UnicodeError):
                pass
        # OSV commonly exits 1 when vulnerabilities are found. That is not a tool failure if JSON is valid.
        acceptable = code == '0' if tool == 'semgrep' else code in ('0','1')
        ok = acceptable and parseable
        all_ok &= ok
        row.append(f"{'Completed' if ok else 'FAILED/UNVERIFIED'} (exit {code})")
    lines.append(f'| {tool} | {row[0]} | {row[1]} |')
lines += ['', '**Overall:** ' + ('REVIEW REQUIRED: scanners ran; interpret findings manually.' if all_ok else 'INCOMPLETE: one or more scanners failed or produced invalid output.'),
          '', 'Limitations:',
          '- This is static source and dependency screening, not malware certification.',
          '- Findings may include vulnerabilities already present in the older version.',
          '- Scanner rule coverage and unsupported languages must be reviewed.',
          '- Submodules and Git LFS contents were not retrieved.',
          '- Windows installer signatures, checksums, build provenance and binaries were not verified.',
          '- Do not install based solely on this report.',
          '', 'Download the artifact to inspect full Semgrep and OSV JSON results and logs.']
(r/'summary.md').write_text('\n'.join(lines)+'\n', encoding='utf-8')
print('\n'.join(lines))

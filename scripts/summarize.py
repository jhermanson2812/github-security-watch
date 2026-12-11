"""Compromise-focused interpretation of existing Semgrep and OSV JSON artifacts.

This is triage, not a malware verdict. Uses only Python standard library.
"""
import json
import re
from collections import Counter
from pathlib import Path

R = Path('results')
R.mkdir(exist_ok=True)

COMPROMISE = re.compile(r'(?i)remote code execution|arbitrary code execution|command injection|code injection|sandbox escape|privilege escalation|authentication bypass|unauthorized access|credential (?:theft|disclosure|exposure|leak)|private key (?:leak|exposure|disclosure|recovery)|secret (?:leak|exposure|disclosure)|information disclosure|data exfiltration|path traversal|arbitrary file (?:read|write)|directory traversal|malicious|backdoor|token theft|account takeover|memory corruption|out.of.bounds (?:read|write)|use.after.free')
LOW_PRIORITY = re.compile(r'(?i)denial.of.service|\bDoS\b|crash|panic|hang|performance|resource exhaustion|dependabot.*cooldown')


def load_json(name):
    path = R / name
    if not path.is_file() or not path.stat().st_size:
        return None, 'missing or empty'
    try:
        return json.loads(path.read_text(encoding='utf-8')), None
    except (ValueError, UnicodeError) as e:
        return None, f'invalid JSON: {type(e).__name__}'


def semgrep_findings(doc, version):
    findings = {}
    for f in doc.get('results', []):
        path = f.get('path', '').replace(f'snapshots/{version}/', '')
        extra = f.get('extra', {})
        # Exact matching across versions is approximate; shifts in line numbers are ignored.
        key = (f.get('check_id',''), path, extra.get('message',''))
        findings[key] = f
    return findings


def osv_findings(doc):
    found = {}
    for source in doc.get('results', []):
        origin = source.get('source',{}).get('path','')
        for pkg in source.get('packages', []):
            package = pkg.get('package',{})
            for vuln in pkg.get('vulnerabilities', []):
                key = (origin, package.get('name',''), vuln.get('id',''))
                found[key] = {'version':package.get('version',''), 'vuln':vuln}
    return found


def risk(text):
    if COMPROMISE.search(text):
        return 'COMPROMISE-RELEVANT'
    if LOW_PRIORITY.search(text):
        return 'LOWER PRIORITY (availability/quality)'
    return 'MANUAL REVIEW (impact not established)'


def clip(text, limit=280):
    return ' '.join(str(text).split())[:limit]


def main():
    meta, meta_error = load_json('release.json')
    meta = meta or {}
    lines = ['# Compromise-focused security screening', '',
             f"Repository: `{meta.get('repository','unknown')}`  ",
             f"Stable releases: `{meta.get('old_tag','?')}` → `{meta.get('new_tag','?')}`", '',
             '**Primary threats:** malware installation, credential theft, data exfiltration, remote control, unauthorized access, privilege escalation and sandbox escape.',
             '**Lower priority:** crashes, denial of service and ordinary software-quality issues unless they enable compromise.', '']
    docs = {}
    failures = []
    for tool in ('semgrep','osv'):
        for version in ('old','new'):
            stem = f'{tool}_{version}'
            data, error = load_json(stem + '.json')
            exit_file = R / (stem + '.exit')
            code = exit_file.read_text().strip() if exit_file.exists() else 'not run'
            acceptable = code == '0' if tool == 'semgrep' else code in ('0','1')
            if error or not acceptable or not isinstance(data,dict):
                failures.append(f'{stem}: exit={code}; {error or "unexpected exit/status"}')
            docs[stem] = data if isinstance(data,dict) else {}
    for version in ('old','new'):
        errors = docs[f'semgrep_{version}'].get('errors',[])
        if errors:
            failures.append(f'semgrep_{version}: {len(errors)} scanner errors (partial rule coverage)')
    old_s = semgrep_findings(docs['semgrep_old'],'old')
    new_s = semgrep_findings(docs['semgrep_new'],'new')
    old_o = osv_findings(docs['osv_old'])
    new_o = osv_findings(docs['osv_new'])
    introduced_s = new_s.keys()-old_s.keys()
    resolved_s = old_s.keys()-new_s.keys()
    introduced_o = new_o.keys()-old_o.keys()
    resolved_o = old_o.keys()-new_o.keys()
    # Plain-language overview first; detailed evidence remains below.
    new_compromise_osv = sum(risk(' '.join([v['vuln'].get('summary',''), v['vuln'].get('details','')])) == 'COMPROMISE-RELEVANT' for k,v in new_o.items() if k not in old_o)
    new_compromise_semgrep = sum(risk(k[0]+' '+k[2]) == 'COMPROMISE-RELEVANT' for k in introduced_s)
    overview = [
        '## Quick answer: What does this mean for my computer?', '',
        '| Question | Result | Plain-English explanation |',
        '|---|---|---|',
        '| Is the new version safe to install? | **NOT VERIFIED** | The checks cannot prove that the installer is harmless. Do not treat this report as a green light. |',
        f'| Any new warnings about theft or unauthorized access? | **{new_compromise_osv + new_compromise_semgrep} potentially relevant matches** | These are automated warning matches, not proof of an attack or malware. Read the details below. |',
        '| Was the downloaded Windows installer verified? | **NO** | The actual MSI/ZIP, its publisher signature and its relationship to the reviewed code were not checked. |',
        '| Were hidden downloads or remote-control features ruled out? | **NO** | These scanners do not fully trace what the program may download, execute or transmit. |',
        f'| Did the security tools finish reliably? | **{"WITH LIMITATIONS" if failures else "YES, WITH COVERAGE LIMITS"}** | {"See scanner errors below." if failures else "Both produced readable results, but they do not cover every possible threat."} |',
        '| What should I do? | **REVIEW BEFORE INSTALLING** | Investigate compromise-related warnings and verify the Windows release artifact first. |',
        '',
        '**How to read this:** A warning means “look closer,” not “malware found.” No warning means only that these checks did not flag the issue.',
        '',
    ]
    lines.extend(overview)
    lines += ['## Assessment', '',
              '**INCOMPLETE / REVIEW REQUIRED. No installation green light.**',
              'This report prioritizes compromise-related indicators, but static scanners cannot establish the absence of malware or prove installer authenticity.',
              '', '## Scanner coverage', '',
              f'- Semgrep findings: old {len(old_s)}, new {len(new_s)}; new/changed signatures {len(introduced_s)}, no longer matched {len(resolved_s)}.',
              f'- OSV advisory/package occurrences: old {len(old_o)}, new {len(new_o)}; newly matched {len(introduced_o)}, no longer matched {len(resolved_o)}.',
              '- A newly matched advisory may reflect a changed dependency version or newly published advisory, not necessarily newly introduced exploitable code.',
              '- Semgrep signature comparison ignores line-number shifts but is not a semantic code diff.', '']
    if failures:
        lines += ['### Scanner limitations or failures', '']
        lines.extend('- '+x for x in failures)
        lines.append('')
    lines += ['## Newly matched dependency advisories, prioritized by compromise potential', '']
    grouped = {'COMPROMISE-RELEVANT':[], 'MANUAL REVIEW (impact not established)':[], 'LOWER PRIORITY (availability/quality)':[]}
    for key in introduced_o:
        record = new_o[key]
        v = record['vuln']
        description = ' '.join([v.get('summary',''),v.get('details','')])
        grouped[risk(description)].append((key,record,description))
    for group in grouped:
        lines += [f'### {group}', '']
        if not grouped[group]:
            lines.append('- None newly matched.')
        for (source,pkg,advisory),record,desc in sorted(grouped[group],key=lambda x:x[0]):
            lines.append(f'- **{pkg} {record["version"]}**, `{advisory}` (`{source}`): {clip(record["vuln"].get("summary") or desc)}')
        lines.append('')
    lines += ['## Newly matched Semgrep findings', '']
    if not introduced_s:
        lines.append('- None newly matched.')
    for key in sorted(introduced_s):
        check,path,message=key
        f=new_s[key]
        label=risk(check+' '+message)
        lines.append(f'- **{label}**: `{check}` in `{path}` at line {f.get("start",{}).get("line","?")}. {clip(message)}')
    lines += ['', '## Existing findings still present', '',
              f'- Dependency advisory/package matches present in both: {len(new_o.keys() & old_o.keys())}.',
              f'- Semgrep signatures present in both: {len(new_s.keys() & old_s.keys())}.',
              '', '## Resolved or no longer matched', '',
              f'- OSV: {len(resolved_o)} advisory/package matches no longer present.',
              f'- Semgrep: {len(resolved_s)} signatures no longer matched.',
              '', '## Essential compromise checks not covered', '',
              '- No malware execution or behavioral analysis was performed.',
              '- No analysis of outbound data flows, permissions, persistence, or remote-control features beyond the scanners’ rule coverage.',
              '- No verification that Windows MSI/ZIP contents correspond to the reviewed source.',
              '- No independent verification of Windows code signatures, release signing keys, checksums, or build provenance.',
              '- No review of runtime downloads or external engines installed after application launch.',
              '- No submodule or Git LFS source content was retrieved.',
              '- Some scanner findings may concern test fixtures or code paths that are not used on Windows.',
              '', '## Recommendation', '',
              '**Do not interpret a low finding count as evidence that installation is safe.** Review compromise-relevant advisories and newly matched code findings, then verify the Windows release artifact and update/download behavior before deciding to install.',
              '', 'Raw JSON reports remain in the workflow artifact for investigation.']
    output = '\n'.join(lines)+'\n'
    (R/'summary.md').write_text(output,encoding='utf-8')
    (R/'compromise_risk_report.txt').write_text(output,encoding='utf-8')
    print(output)

if __name__=='__main__':
    main()

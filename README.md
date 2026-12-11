# GitHub Security Watch: on-demand trial

One public repository, one manual workflow, and temporary source checkouts on GitHub-hosted runners. No schedule, no forks, no local installs. The workflow uses **Semgrep Community Edition** and **OSV-Scanner** to inspect the two most recently published stable releases of the selected public repository.

## Install

Copy `.github/workflows/security-scan.yml` and the two `scripts/*.py` files into the **root** of your existing `github-security-watch` GitHub repository. Keep the directory paths exactly as shown. You may leave the old `monitor.yml` temporarily, but **disable or delete its six-hour schedule** to meet the on-demand-only requirement. Commit changes to `main`.

## Run

1. Open GitHub → your `github-security-watch` repository → **Actions**.
2. Select **On-demand release security screening**.
3. Choose **Run workflow**. In **repository**, enter `storytold/craft-anything`.
4. Run. The workflow checks the two most recent stable releases automatically.
5. Read the **Summary** and download the **security-screening-results** artifact for JSON findings and logs.

To add another ArtCraft tool, simply enter its verified public `owner/repo` path in the same field. No other repository needs to be copied into your GitHub account. Only one repository is processed per run in this initial version.

## What it does / doesn't do

- Resolves the two most recently *published* stable releases, not necessarily semantic-version order.
- Fetches shallow, detached source checkouts without submodules or LFS smudge; does not run repository build/install scripts.
- Runs Semgrep CE with its `p/default` rules and OSV-Scanner 2.7.1 against both versions.
- Uploads raw JSON, logs, release metadata, and an honest summary. A Semgrep result with no findings does not imply safety.
- **Does not** yet produce a vetted delta-only risk assessment, check Windows MSI provenance, or certify an installer as safe.
- OSV exit code 1 can mean vulnerabilities were detected; the summary accepts valid JSON in that case but never gives a green light.

## Security notes

The workflow has no repository token permissions and no secrets. Treat scanned source as untrusted. This initial proof of concept installs Semgrep from PyPI and uses an OSV container tag; for production, pin scanner versions and image digests after validation. Public workflow logs and uploaded artifacts are visible to others. Avoid scanning private code or uploading confidential information.

## Testing limitations

Scripts were syntax-checked and unit-tested locally with sample data, but **a live GitHub Actions run is still required** to verify the scanners' CLI versions and compatibility. If a scanner fails, the summary marks it failed/incomplete. The job's green completion indicator is not a safety verdict.

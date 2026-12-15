# Secret hygiene

This page records how the repository itself is checked for leaked credentials, personal paths, and
other sensitive data. It is separate from what sbom-lite does to a scanned target: the tool
redacts credential-shaped strings in its own output, while this page is about the sbom-lite source
tree, commits, and release artefacts.

## What is scanned

- **Every tracked file** with the pytest guard in `tests/test_secret_hygiene.py`.
- **The checked-out tree** with TruffleHog on every CI run.
- **The full git history** with TruffleHog on every CI run, so a secret that was committed and then
  removed is still caught.
- **The built wheel and sdist** are inspected by the `package build` CI job; the packaging check
  is that no local caches, virtualenvs, `.env` files, keys, or scan outputs are included.

Exclusions are limited to VCS, build, virtualenv, and cache directories
(`.github/trufflehog-exclude.txt`). Source files, tests, fixtures, documentation, and workflows are
never excluded.

## Tools

- [TruffleHog](https://github.com/trufflesecurity/trufflehog) `3.100.1`, pinned by release and
  SHA-256 in `.github/workflows/ci.yml`. The binary is installed from the upstream release and
  verified before use.
- `tests/test_secret_hygiene.py`: an offline guard for high-confidence token formats (AWS, GitHub,
  Slack, Stripe, Google, PEM private keys, credential-bearing database URIs) and personal absolute
  paths.
- `tools/trufflehog_gate.py`: runs the full-history scan and fails on any finding except the
  documented synthetic fixture.

TruffleHog runs with `--no-verification`. That is deliberate: verification can send a candidate
credential to a third-party provider, and a repository scan must not exfiltrate the very secret it
is trying to contain. The trade-off is that no result is marked "verified"; the guard relies on
detectors plus human review of any unexpected finding.

## Audit of 2026-12-14

The audit covered the working tree and all commits reachable from `main`.

| Check | Result |
|---|---|
| Current tree, TruffleHog | 0 findings |
| Full git history, TruffleHog | 1 finding: the synthetic Postgres URI in `tests/test_redact.py`, allowlisted |
| Verified secrets | 0; verification was disabled by design |
| Personal absolute paths | Only documented placeholders (`/home/you`, `/home/linuxbrew`, `/tmp/sbom-lite-*`) |
| Private IP addresses | none |
| Real internal hostnames in tracked files | none |
| `bandit` | clean |
| `pip-audit` | clean |
| Wheel/sdist contents | no caches, virtualenvs, `.env` files, or scan outputs |
| Extracted wheel/sdist, TruffleHog | 0 findings |

Scanning the compressed sdist directly reports the same synthetic fixture because archive bytes are
opaque to the line-level `trufflehog:ignore` tag. Extracting it and scanning the files reports zero
findings.

The `package build` CI job repeats this on every pull request: it builds the artefacts, runs
`twine check`, inspects them with `tools/check_dist.py`, and installs the wheel in a clean venv for
a fixture scan. The job is a required check, so a packaging regression cannot be merged unnoticed.

The single history finding is the fake credential
`postgres://app:s3cr3t@db.example/db` used to prove that `sbom_lite.redact` removes passwords from <!-- trufflehog:ignore synthetic example -->
evidence and errors. It has been present since the first redaction test. The current source line
carries a `trufflehog:ignore` tag, and `tools/trufflehog_gate.py` allows exactly the normalised
value for history. The value is not a credential: `db.example` is reserved for documentation and
the password is the literal string `s3cr3t`.

The audit also found an unrelated third-party feedback email embedded in the generated
`docs/architecture.html` footer. It was removed from the current page; earlier commits still
contain it, as is normal for public history, and it is a support address rather than a credential.
The Archify issue link remains as attribution. Upstream licence attribution in the vendored
CycloneDX/SPDX schemas still contains the schema author's email and is not project data.

Git author addresses are public GitHub identities and are not treated as leaked secrets. Rewriting
history to remove them would change every commit and release tag, so it is deliberately not done.

## Allowlist policy

1. **No broad file exclusions.** A source or test file is never excluded from the scan.
2. **Inline `trufflehog:ignore`** is only for synthetic fixtures that exist to test redaction, and
   the line must explain that it is synthetic.
3. **History allowlist** in `tools/trufflehog_gate.py` is an exact value, not a path or detector
   exclusion. Adding a value requires a comment explaining why it is not a credential.
4. The pytest guard scans the same files, so a secret added next to an ignored fixture still fails.
5. **CI actions are pinned to full commit SHAs** with version comments. Dependabot updates the pins,
   and the PyPI trusted-publishing action is pinned to a commit on `release/v1`; no release token
   exists in repository secrets.

## Run it locally

```bash
TRUFFLEHOG_VERSION=3.100.1
curl -sSfL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" \
  -o /tmp/trufflehog.tar.gz
echo "b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69  /tmp/trufflehog.tar.gz" | sha256sum -c -
tar -xzf /tmp/trufflehog.tar.gz -C /tmp trufflehog
sudo install -m 0755 /tmp/trufflehog /usr/local/bin/trufflehog

trufflehog filesystem . --no-update --no-verification --fail \
  --exclude-paths .github/trufflehog-exclude.txt
python tools/trufflehog_gate.py
pytest -q tests/test_secret_hygiene.py

python -m build
python tools/check_dist.py dist

```

## Limitations

- Detectors and regexes cannot prove the absence of every possible secret format. They are a
  safety net, not a guarantee; review unusual changes to fixtures, documentation, and workflows.
- Verification is disabled, so a valid but unrecognised credential is reported as unverified and
  needs a human decision. The history gate fails on it rather than silently accepting it.
- The allowlist contains one synthetic value. It is reviewed whenever the redaction tests change.
- The audit covers this repository, not the container images or filesystems sbom-lite scans.

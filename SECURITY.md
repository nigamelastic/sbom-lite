# Security Policy

## What this project promises

sbom-lite reads; it never writes to, installs into, patches, or removes anything from the target
it scans. It has no network code in its default path and never uploads an SBOM. Those promises
are enforced by tests and are part of every milestone gate.

If you find a way to make sbom-lite modify a target, escape the scan root through a symlink,
execute a package manager, contact the network without `--allow-network`, leak a credential into
output, or produce output that disguises an inference as a fact, that is a security bug. Please
report it privately.

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` (pre-release) | Yes, fixes land on `main` |
| anything older | No |

Until 1.0 there are no long-term support branches. Fixes are released from `main`.

## How to report a vulnerability

**Do not open a public issue, pull request, or discussion.**

Use GitHub's private vulnerability reporting for this repository:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the issue, affected version or commit, and the smallest reproduction you can build.

If private reporting is unavailable, contact the maintainers listed in `GOVERNANCE.md` through a
private channel and ask for a secure address. Do not include exploit details in the first message.

If the maintainers cannot be reached and the issue is already public elsewhere, open a minimal
issue that says only "security report pending, please contact the maintainers privately".

### What to include

- A description of the impact, in terms of the promises above.
- Steps to reproduce, preferably against a **synthetic** tree you created.
- The version, commit, platform, and Python version.
- Whether you are willing to be credited.

### What not to include

- Real credentials, tokens, private keys, or personal data.
- Real customer paths, internal hostnames, or data from a system you do not own.
- Third-party vulnerability details that are not yet public.
- Working exploit code aimed at a live system. A minimal proof of concept against a synthetic
  fixture is enough.

Redact before you paste. If a credential is required to demonstrate the bug, use an obviously
fake value such as `AKIAIOSFODNN7EXAMPLE`. <!-- trufflehog:ignore synthetic example -->

## What to expect

| Stage | Target |
|---|---|
| Acknowledgement | 3 working days |
| Initial assessment | 10 working days |
| Fix or mitigation plan | 30 days for high severity, best effort otherwise |
| Public disclosure | Coordinated with you, after a fix is available |

This is a volunteer project, so these are targets, not a commercial SLA. If a deadline slips we
will tell you rather than go quiet.

## Safe harbour

We consider good-faith security research on sbom-lite itself to be authorised. That means you may
test the tool against trees and fixtures you own or have permission to use, and share findings
with us privately. It does not authorise testing against third-party systems, scanning networks,
or using the project to attack anything.

## Scope

In scope:

- The `sbom-lite` package and its bundled synthetic index.
- The read-only guard and its tests.
- Exporters producing CycloneDX or SPDX output.
- The CI workflow and release artefacts.

Out of scope:

- Vulnerabilities in third-party dependencies. Report those upstream; we track them with
  `pip-audit` and Dependabot.
- Theoretical weaknesses that require modifying the local Python installation or running
  untrusted code with the same privileges.
- Missing features, including "it does not detect component X". That is a normal issue.
- Any use of the tool that violates the project's non-goals.

## Disclosure

We will publish a GitHub Security Advisory once a fix is available, crediting reporters who ask
to be credited. We will not publish your personal data. Please give us a reasonable window before
disclosing publicly; 90 days from acknowledgement is the default, shorter by agreement if a fix
ships sooner.

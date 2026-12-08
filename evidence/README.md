# Automated configuration evidence

Security teams still collect much of their audit evidence by hand: log in, find the setting, take a
screenshot, crop it, file it. AuditLens collects it automatically every day, and the result is
stronger evidence than a screenshot.

| A manual screenshot | An AuditLens evidence record |
|---|---|
| One moment, one page of results | The **full population** (every user, every key, every rule) |
| Can be edited, no way to tell | **SHA-256 of every file**, in a manifest **signed with Sigstore** and **hash-chained** to the previous day |
| "Trust me, this is from Okta" | The **exact API request** that produced it, so an auditor can reproduce it |
| Shows a setting | **Tests** the setting against your policy and lists every exception |
| Collected once, before the audit | Collected **daily**, so you can show the control **operated all period** |
| Someone has to notice a problem | A **GitHub issue** opens when a control starts failing and closes when it passes again |

It still produces a picture for reviewers who want one: every record is rendered as a page (HTML + PNG)
generated from the raw data, showing the source request and hashes.

## Controls (`controls/config_controls.yaml`)

| System | Controls |
|---|---|
| GitHub | CF-01 branch protection · CF-02 security review required · CF-03 secret scanning + push protection · CF-04 Dependabot · CF-05 vulnerability SLA · CF-06 admin access |
| Okta | CF-10 password policy · CF-11 MFA enrollment (full population) · CF-12 inactive accounts · CF-13 super admins · CF-14 MFA required at sign-in |
| AWS | CF-20 root MFA, no root keys · CF-21 password policy · CF-22 console MFA · CF-23 key rotation · CF-24 CloudTrail · CF-25 S3 Block Public Access · CF-26 EBS encryption |
| Browser (no API) | Any page you list, captured with headless Chromium; an `expect_text` turns the screenshot into a test |

Each maps to SOC 2 and ISO 27001. Thresholds (password length, inactivity days, SLA days...) live in
`auditlens-evidence.yml`, so they match *your* policies.

## Security by design

- **Read-only everywhere.** A fine-grained GitHub token with read permissions only, an Okta service app with
  `*.read` scopes and the Read-Only Administrator role, and AWS's `SecurityAudit` policy.
- **No long-lived cloud keys.** AWS access uses GitHub's OIDC login; the role trusts only your evidence repo's main branch.
- **Okta without API tokens.** Private-key JWT (RFC 7523), as Okta recommends over SSWS tokens.
- **Data minimisation.** Only the fields a test needs are stored: logins and dates, no names or phone numbers.
- **Private locker.** Evidence lives in a private repository; failure issues are opened there too.

## Try it without any accounts

```bash
pip install pyyaml playwright && python -m playwright install chromium
python -m auditlens.collect run --demo broken --locker /tmp/demo-locker --png
python -m auditlens.collect run --demo fixed  --locker /tmp/demo-locker --png     # the next day: drift detected
python -m auditlens.collect verify    --locker /tmp/demo-locker
python -m auditlens.collect dashboard --locker /tmp/demo-locker && open /tmp/demo-locker/dashboard.html
python -m auditlens.collect ask --locker /tmp/demo-locker "Show MFA enforcement for the last 30 days"
```
Demo runs use fictional systems and are labelled **DEMO DATA** on every page.

## Commands

| Command | What it does |
|---|---|
| `run` | Collect, test, render, hash, chain. `--png` adds images, `--narratives` adds AI-drafted control narratives |
| `verify` | Recomputes every hash and chain link; any edit or deletion is reported |
| `dashboard` | Today's status, operating effectiveness over 90 days, links to each evidence page |
| `ask "…"` | Answers an auditor request ("CloudTrail logging for Q3") with pass rates, exception dates and file paths, all taken from the locker |
| `issues` | Opens or closes a GitHub issue per failing control |
| `login` | Signs in once in a real browser and saves the session for screenshot pages behind a login |

## Okta: permission for CF-13 (super admins)

The **Read-Only Administrator** role can read users, MFA factors and policies, but Okta does not let it
list other users' admin roles. CF-13 then shows "not verified" while the other Okta controls still run.
To verify CF-13, give the service app a **custom admin role** with only the
**View roles, resources, and admin assignments** permission (Security → Administrators → Roles).

## Setup

See the step-by-step guide in the AuditLens README, or run `bash evidence/setup.sh` and follow its output.

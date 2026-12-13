"""AWS evidence: root protection, IAM hygiene, logging, storage exposure, encryption (CF-20..CF-26).

Credential: no access keys. In GitHub Actions the workflow assumes a read-only IAM role through
GitHub's OIDC identity provider (aws/evidence-role.yaml creates it, with AWS's SecurityAudit
policy and trust limited to this repository). Locally, any read-only AWS profile works.
"""
from __future__ import annotations

import csv
import io
import time
from datetime import datetime

from .core import EvidenceRecord, Snapshots, days_since, error_record

CONTROLS = ["CF-20", "CF-21", "CF-22", "CF-23", "CF-24", "CF-25", "CF-26"]
DEFAULT_PASSWORD = {"min_length": 14, "require_symbols": True, "require_numbers": True,
                    "require_uppercase": True, "require_lowercase": True, "min_reuse_prevention": 5}


def _code(e: Exception) -> str:
    return getattr(e, "response", {}).get("Error", {}).get("Code", "")


def _sections(session, regions: list[str], snaps: Snapshots, account: str):
    """Each read is its own section, so one denied API call cannot hide the evidence from the others."""
    iam = session.client("iam")

    def account_summary():
        summary = iam.get_account_summary()["SummaryMap"]
        snaps.save("account_summary", {k: summary.get(k) for k in ("AccountMFAEnabled", "AccountAccessKeysPresent", "Users")},
                   "iam:GetAccountSummary")
        return summary

    def password_policy():
        try:
            policy = iam.get_account_password_policy()["PasswordPolicy"]
        except Exception as e:  # noqa: BLE001
            if _code(e) != "NoSuchEntity":
                raise
            policy = None
        snaps.save("password_policy", policy, "iam:GetAccountPasswordPolicy")
        return policy

    def credential_report():
        for _ in range(10):                               # the report is generated asynchronously
            if iam.generate_credential_report()["State"] == "COMPLETE":
                break
            time.sleep(2)
        content = iam.get_credential_report()["Content"]
        report = list(csv.DictReader(io.StringIO(content.decode() if isinstance(content, bytes) else content)))
        keep = ("user", "arn", "password_enabled", "password_last_used", "mfa_active", "user_creation_time",
                "access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date",
                "access_key_2_active", "access_key_2_last_rotated", "access_key_2_last_used_date")
        report = [{k: r.get(k) for k in keep} for r in report]
        snaps.save("credential_report", report, "iam:GenerateCredentialReport + iam:GetCredentialReport")
        return report

    def cloudtrail_trails():
        trails = []
        ct = session.client("cloudtrail", region_name=regions[0])
        for t in ct.describe_trails(includeShadowTrails=True)["trailList"]:
            st = ct.get_trail_status(Name=t["TrailARN"])
            trails.append({"name": t["Name"], "multi_region": t.get("IsMultiRegionTrail"), "home_region": t.get("HomeRegion"),
                           "logging": st.get("IsLogging"), "log_validation": t.get("LogFileValidationEnabled"),
                           "s3_bucket": t.get("S3BucketName")})
        snaps.save("cloudtrail_trails", trails, f"cloudtrail:DescribeTrails + GetTrailStatus ({regions[0]})")
        return trails

    def s3_account_public_access_block():
        try:
            pab = session.client("s3control", region_name=regions[0]).get_public_access_block(AccountId=account)[
                "PublicAccessBlockConfiguration"]
        except Exception as e:  # noqa: BLE001
            if _code(e) != "NoSuchPublicAccessBlockConfiguration":
                raise
            pab = None
        snaps.save("s3_account_public_access_block", pab, "s3:GetAccountPublicAccessBlock")
        return pab

    def ebs_encryption_by_default():
        ebs = {r: session.client("ec2", region_name=r).get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
               for r in regions}
        snaps.save("ebs_encryption_by_default", ebs, "ec2:GetEbsEncryptionByDefault (each in-scope region)")
        return ebs

    return [account_summary, password_policy, credential_report, cloudtrail_trails,
            s3_account_public_access_block, ebs_encryption_by_default]


NEEDS = {"CF-20": ["account_summary"], "CF-21": ["password_policy"], "CF-22": ["credential_report"],
         "CF-23": ["credential_report"], "CF-24": ["cloudtrail_trails"], "CF-25": ["s3_account_public_access_block"],
         "CF-26": ["ebs_encryption_by_default"]}


def snapshot_account(session, regions: list[str], snaps: Snapshots) -> tuple[dict, dict]:
    """Returns (data, errors): data per section that was read, and the error for each section that wasn't."""
    ident = session.client("sts").get_caller_identity()
    account = ident["Account"]
    snaps.save("caller_identity", {"Account": account, "Arn": ident["Arn"]}, "sts:GetCallerIdentity")
    s, errors = {"account": account}, {}
    for read in _sections(session, regions, snaps, account):
        try:
            s[read.__name__] = read()
        except Exception as e:  # noqa: BLE001
            errors[read.__name__] = e
    return s, errors


# ---------------- control tests ----------------

def _ts(now):
    return now.isoformat(timespec="seconds")


def test_cf20(acct, s, srefs, now, cfg) -> EvidenceRecord:
    mfa = s["account_summary"].get("AccountMFAEnabled") == 1
    keys = s["account_summary"].get("AccountAccessKeysPresent") == 1
    root = next((r for r in s.get("credential_report") or [] if r["user"] == "<root_account>"), None)
    no_password = root is not None and root.get("password_enabled") in ("false", "not_supported")
    rows = [{"check": "Root MFA enabled", "value": mfa, "_ok": mfa or no_password},
            {"check": "Root has no console password", "value": no_password if root else "unknown (no credential report)",
             "_ok": mfa or no_password},
            {"check": "Root has no access keys", "value": not keys, "_ok": not keys}]
    ok = (mfa or no_password) and not keys
    if mfa:
        sign_in = "Root MFA enabled"
    elif no_password:
        sign_in = "Root has no console password (cannot sign in, so MFA does not apply)"
    else:
        sign_in = "Root MFA NOT enabled"
    return EvidenceRecord("CF-20", "aws", acct, "pass" if ok else "fail",
                          f"{sign_in}; root access keys {'present' if keys else 'none'}.",
                          ["check", "value"], rows, {}, srefs("account_summary", "credential_report"), _ts(now))


def test_cf21(acct, s, srefs, now, cfg) -> EvidenceRecord:
    std = {**DEFAULT_PASSWORD, **(cfg.get("password") or {})}
    p = s["password_policy"]
    report = s.get("credential_report")
    if not p and report and _report_complete(s):
        pw_users = [r["user"] for r in report if r["user"] != "<root_account>" and r["password_enabled"] == "true"]
        if not pw_users:
            # Some account types (e.g. AWS "project" accounts) cannot set a password policy. With no IAM user
            # able to sign in with a password, the policy governs nobody; any such user makes this fail again.
            return EvidenceRecord("CF-21", "aws", acct, "not_applicable",
                                  "No IAM account password policy, but no IAM user has a console password "
                                  "(sign-in is through SSO), so the policy would govern nobody.",
                                  ["setting", "required", "actual"],
                                  [{"setting": "IAM users with console passwords", "required": "0, or a policy",
                                    "actual": 0, "_ok": True}],
                                  std, srefs("password_policy", "credential_report"), _ts(now))
    if not p:
        return EvidenceRecord("CF-21", "aws", acct, "fail", "No IAM account password policy is set (AWS defaults apply).",
                              ["setting", "required", "actual"],
                              [{"setting": "password policy", "required": "exists", "actual": "none", "_ok": False}],
                              std, srefs("password_policy"), _ts(now))
    checks = [
        ("Minimum length", f"≥ {std['min_length']}", p.get("MinimumPasswordLength"), (p.get("MinimumPasswordLength") or 0) >= std["min_length"]),
        ("Requires symbols", std["require_symbols"], p.get("RequireSymbols"), bool(p.get("RequireSymbols")) or not std["require_symbols"]),
        ("Requires numbers", std["require_numbers"], p.get("RequireNumbers"), bool(p.get("RequireNumbers")) or not std["require_numbers"]),
        ("Requires uppercase", std["require_uppercase"], p.get("RequireUppercaseCharacters"), bool(p.get("RequireUppercaseCharacters")) or not std["require_uppercase"]),
        ("Requires lowercase", std["require_lowercase"], p.get("RequireLowercaseCharacters"), bool(p.get("RequireLowercaseCharacters")) or not std["require_lowercase"]),
        ("Reuse prevention", f"≥ {std['min_reuse_prevention']}", p.get("PasswordReusePrevention"), (p.get("PasswordReusePrevention") or 0) >= std["min_reuse_prevention"]),
    ]
    rows = [{"setting": n, "required": r, "actual": a, "_ok": ok} for n, r, a, ok in checks]
    bad = [r["setting"] for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-21", "aws", acct, "fail" if bad else "pass",
                          "Password policy meets the standard." if not bad else "Below standard: " + ", ".join(bad) + ".",
                          ["setting", "required", "actual"], rows, std, srefs("password_policy"), _ts(now))


def _report_complete(s) -> bool:
    """The credential report always includes the root account; without it the report is incomplete."""
    return any(r["user"] == "<root_account>" for r in s["credential_report"])


def test_cf22(acct, s, srefs, now, cfg) -> EvidenceRecord:
    if not _report_complete(s):
        return EvidenceRecord("CF-22", "aws", acct, "error", "The IAM credential report is incomplete (no root row).",
                              sources=srefs("credential_report"), collected_at=_ts(now))
    rows = [{"user": r["user"], "console_password": r["password_enabled"], "mfa": r["mfa_active"],
             "_ok": r["mfa_active"] == "true"}
            for r in s["credential_report"] if r["user"] != "<root_account>" and r["password_enabled"] == "true"]
    bad = [r for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-22", "aws", acct, "fail" if bad else "pass",
                          f"{len(rows) - len(bad)} of {len(rows)} console users have MFA." if rows else
                          "No IAM users have console passwords (access is through SSO or roles).",
                          ["user", "console_password", "mfa"], rows, {}, srefs("credential_report"), _ts(now))


def test_cf23(acct, s, srefs, now, cfg) -> EvidenceRecord:
    if not _report_complete(s):
        return EvidenceRecord("CF-23", "aws", acct, "error", "The IAM credential report is incomplete (no root row).",
                              sources=srefs("credential_report"), collected_at=_ts(now))
    limit = int(cfg.get("key_max_age_days", 90))
    rows = []
    for r in s["credential_report"]:
        if r["user"] == "<root_account>":
            continue
        for n in ("1", "2"):
            if r.get(f"access_key_{n}_active") != "true":
                continue
            age = days_since(r.get(f"access_key_{n}_last_rotated"), now)
            used = days_since(r.get(f"access_key_{n}_last_used_date"), now)
            idle = used if used is not None else age
            rows.append({"user": r["user"], "key": f"access key {n}", "age_days": age,
                         "last_used_days_ago": used if used is not None else "never",
                         "_ok": (age or 0) <= limit and (idle or 0) <= limit})
    bad = [r for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-23", "aws", acct, "fail" if bad else "pass",
                          f"{len(rows)} active access key{'s' if len(rows) != 1 else ''}; {len(bad)} older than or unused for {limit}+ days."
                          if rows else "No active IAM user access keys.",
                          ["user", "key", "age_days", "last_used_days_ago"], rows, {"key_max_age_days": limit},
                          srefs("credential_report"), _ts(now))


def test_cf24(acct, s, srefs, now, cfg) -> EvidenceRecord:
    rows = [{"trail": t["name"], "multi_region": t["multi_region"], "logging": t["logging"],
             "log_file_validation": t["log_validation"], "_ok": bool(t["multi_region"] and t["logging"])}
            for t in s["cloudtrail_trails"]]
    ok = any(r["_ok"] for r in rows)
    for r in rows:                          # one good trail satisfies the control; others are informational
        r["_ok"] = r["_ok"] or ok
    return EvidenceRecord("CF-24", "aws", acct, "pass" if ok else "fail",
                          "A multi-region trail is logging." if ok else
                          ("No multi-region trail is logging." if rows else "No CloudTrail trails exist."),
                          ["trail", "multi_region", "logging", "log_file_validation"],
                          rows or [{"trail": "(none)", "multi_region": False, "logging": False, "log_file_validation": False, "_ok": False}],
                          {}, srefs("cloudtrail_trails"), _ts(now))


def test_cf25(acct, s, srefs, now, cfg) -> EvidenceRecord:
    pab = s["s3_account_public_access_block"] or {}
    keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    rows = [{"setting": k, "enabled": bool(pab.get(k)), "_ok": bool(pab.get(k))} for k in keys]
    bad = [r["setting"] for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-25", "aws", acct, "fail" if bad else "pass",
                          "All four account-level Block Public Access settings are on." if not bad else
                          "Off at account level: " + ", ".join(bad) + ".",
                          ["setting", "enabled"], rows, {}, srefs("s3_account_public_access_block"), _ts(now))


def test_cf26(acct, s, srefs, now, cfg) -> EvidenceRecord:
    rows = [{"region": r, "encryption_by_default": v, "_ok": bool(v)} for r, v in s["ebs_encryption_by_default"].items()]
    bad = [r["region"] for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-26", "aws", acct, "fail" if bad else "pass",
                          f"EBS encryption by default is on in {len(rows)} region{'s' if len(rows) != 1 else ''}." if not bad else
                          "Off in: " + ", ".join(bad) + ".",
                          ["region", "encryption_by_default"], rows, {}, srefs("ebs_encryption_by_default"), _ts(now))


TESTS = [test_cf20, test_cf21, test_cf22, test_cf23, test_cf24, test_cf25, test_cf26]


def collect(cfg: dict, root, now: datetime, env: dict, session=None) -> list[EvidenceRecord]:
    regions = cfg.get("regions") or ["us-east-1"]
    if session is None:
        try:
            import boto3
        except ImportError:
            return [error_record(c, "aws", "aws", RuntimeError("boto3 is not installed (pip install boto3)"), now) for c in CONTROLS]
        session = boto3.Session(region_name=regions[0])
    try:
        acct = session.client("sts").get_caller_identity()["Account"]
    except Exception as e:  # noqa: BLE001
        return [error_record(c, "aws", "aws", e, now) for c in CONTROLS]
    target = f"aws:{acct}"
    snaps = Snapshots(root, "aws", target)
    try:
        s, errors = snapshot_account(session, regions, snaps)
    except Exception as e:  # noqa: BLE001
        return [error_record(c, "aws", target, e, now) for c in CONTROLS]
    out = []
    for t in TESTS:
        cid = t.__name__.replace("test_cf", "CF-")
        missing = [n for n in NEEDS[cid] if n not in s]
        if missing:
            out.append(error_record(cid, "aws", target, errors[missing[0]], now))
            continue
        try:
            out.append(t(target, s, snaps.refs, now, cfg))
        except Exception as e:  # noqa: BLE001
            out.append(error_record(cid, "aws", target, e, now))
    return out

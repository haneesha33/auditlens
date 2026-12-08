"""Fake GitHub / Okta / AWS APIs for testing the evidence collectors without real accounts.

The data is fictional and deliberately mixed: some controls pass, some fail, so every code path runs.
Use `scenario="fixed"` to simulate the next day after remediation (drift detection).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

NOW = datetime.now(timezone.utc)


def ago(days: int) -> str:
    return (NOW - timedelta(days=days)).isoformat().replace("+00:00", "Z")


class FakeGitHub:
    def __init__(self, scenario: str = "broken"):
        self.s = scenario

    def get(self, path):
        fixed = self.s == "fixed"
        if path.endswith("/rules/branches/main"):
            return ([{"type": "pull_request", "parameters": {"required_approving_review_count": 0}},
                     {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "auditlens"}]}},
                     {"type": "deletion"}] + ([{"type": "non_fast_forward"}] if fixed else [])), 200
        if path.endswith("/protection"):
            from auditlens.collect.core import HttpError
            raise HttpError(404, path, "Branch not protected")
        if path.endswith("/vulnerability-alerts"):
            return None, 204
        if path.startswith("/repos/") and path.count("/") == 3:
            return {"full_name": path[7:], "default_branch": "main", "visibility": "public", "archived": False,
                    "security_and_analysis": {"secret_scanning": {"status": "enabled"},
                                              "secret_scanning_push_protection": {"status": "enabled" if fixed else "disabled"},
                                              "dependabot_security_updates": {"status": "enabled"}}}, 200
        raise AssertionError(path)

    def get_all(self, path):
        if "/dependabot/alerts" in path:
            return [{"number": 7, "created_at": ago(41), "html_url": "https://github.com/x/7",
                     "security_advisory": {"severity": "critical", "ghsa_id": "GHSA-jfh8-c2jp-5v3q", "cve_id": "CVE-2021-44228"},
                     "dependency": {"package": {"name": "org.apache.logging.log4j:log4j-core"}}},
                    {"number": 8, "created_at": ago(3), "security_advisory": {"severity": "high", "ghsa_id": "GHSA-x", "cve_id": None},
                     "dependency": {"package": {"name": "requests"}}}]
        if "/collaborators" in path:
            return [{"login": "haneesha33", "role_name": "admin", "permissions": {"admin": True}}]
        raise AssertionError(path)

    def exists(self, path):
        return True


class FakeOkta:
    base = "https://integrator-1234567.okta.com"
    auth = "OAuth service app (private-key JWT, read-only scopes)"

    def __init__(self, scenario: str = "broken"):
        self.s = scenario
        self.users = [
            {"id": "u1", "status": "ACTIVE", "profile": {"login": "ana.test@example.com"}, "created": ago(200), "lastLogin": ago(1), "activated": ago(200)},
            {"id": "u2", "status": "ACTIVE", "profile": {"login": "ben.test@example.com"}, "created": ago(200), "lastLogin": ago(130), "activated": ago(200)},
            {"id": "u3", "status": "ACTIVE", "profile": {"login": "cara.test@example.com"}, "created": ago(20), "lastLogin": None, "activated": ago(20)},
            {"id": "u4", "status": "SUSPENDED", "profile": {"login": "dev.test@example.com"}, "created": ago(300), "lastLogin": ago(250)},
        ]

    def get_all(self, path):
        if "type=PASSWORD" in path:
            return [{"id": "p1", "name": "Default Policy", "status": "ACTIVE", "priority": 1, "settings": {"password": {
                "complexity": {"minLength": 12 if self.s == "fixed" else 8, "minLowerCase": 1, "minUpperCase": 1, "minNumber": 1},
                "age": {"historyCount": 4}, "lockout": {"maxAttempts": 10}}}}]
        if path.startswith("/api/v1/users"):
            return self.users
        if "type=ACCESS_POLICY" in path:
            return [{"id": "ap1", "name": "Okta Dashboard", "status": "ACTIVE"}, {"id": "ap2", "name": "Any two factors", "status": "ACTIVE"}]
        raise AssertionError(path)

    def get(self, path):
        if path.endswith("/factors"):
            uid = path.split("/")[4]
            if uid == "u2" and self.s != "fixed":
                return []
            return [{"factorType": "token:software:totp" if uid != "u1" else "push", "provider": "OKTA", "status": "ACTIVE"}]
        if path.endswith("/roles"):
            return [{"type": "SUPER_ADMIN"}] if path.split("/")[4] == "u1" else []
        if path.endswith("/rules"):
            if "ap1" in path:
                return [{"name": "Catch-all Rule", "status": "ACTIVE", "actions": {"appSignOn": {"access": "ALLOW",
                         "verificationMethod": {"factorMode": "2FA" if self.s == "fixed" else "1FA"}}}}]
            return [{"name": "Catch-all Rule", "status": "ACTIVE", "actions": {"appSignOn": {"access": "ALLOW", "verificationMethod": {"factorMode": "2FA"}}}}]
        raise AssertionError(path)


class _Client:
    def __init__(self, svc, scenario):
        self.svc, self.s = svc, scenario

    def get_caller_identity(self):
        return {"Account": "111122223333", "Arn": "arn:aws:sts::111122223333:assumed-role/AuditLensEvidenceReadOnly/gha"}

    def get_account_summary(self):
        return {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0, "Users": 2}}

    def get_account_password_policy(self):
        if self.s != "fixed":
            class E(Exception):
                response = {"Error": {"Code": "NoSuchEntity"}}
            raise E()
        return {"PasswordPolicy": {"MinimumPasswordLength": 14, "RequireSymbols": True, "RequireNumbers": True,
                                   "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True, "PasswordReusePrevention": 5}}

    def generate_credential_report(self):
        return {"State": "COMPLETE"}

    def get_credential_report(self):
        rows = ["user,arn,password_enabled,password_last_used,mfa_active,user_creation_time,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date",
                f"<root_account>,arn:aws:iam::111122223333:root,not_supported,{ago(2)},true,{ago(400)},false,N/A,N/A,false,N/A,N/A",
                f"alice-admin,arn:aws:iam::111122223333:user/alice-admin,true,{ago(5)},true,{ago(300)},false,N/A,N/A,false,N/A,N/A",
                f"ci-legacy,arn:aws:iam::111122223333:user/ci-legacy,false,N/A,false,{ago(300)},true,{ago(150 if self.s != 'fixed' else 10)},{ago(120 if self.s != 'fixed' else 1)},false,N/A,N/A"]
        return {"Content": "\n".join(rows).encode()}

    def describe_trails(self, includeShadowTrails=True):
        return {"trailList": [{"Name": "org-trail", "TrailARN": "arn:trail", "IsMultiRegionTrail": True, "HomeRegion": "us-east-1",
                               "LogFileValidationEnabled": True, "S3BucketName": "cloudtrail-logs"}]}

    def get_trail_status(self, Name):
        return {"IsLogging": True}

    def get_public_access_block(self, AccountId):
        return {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
                                                   "RestrictPublicBuckets": True}}

    def get_ebs_encryption_by_default(self):
        return {"EbsEncryptionByDefault": self.s == "fixed"}


class FakeAWSSession:
    def __init__(self, scenario: str = "broken"):
        self.s = scenario

    def client(self, svc, region_name=None):
        return _Client(svc, self.s)

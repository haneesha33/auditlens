"""Okta evidence: authentication, MFA, inactive accounts, privileged access (CF-10..CF-14).

Preferred credential: an OAuth 2.0 *service app* using private-key JWT with read-only scopes
(okta.users.read okta.policies.read okta.roles.read). Okta recommends this over SSWS API tokens:
it's scoped, and the private key never leaves GitHub's secret store. DPoP (sender-constrained
tokens) is supported, so Okta's default "Require DPoP" setting can stay on.
Fallback: OKTA_API_TOKEN (SSWS) created by a Read-Only Administrator.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.parse
import uuid
from datetime import datetime

from .core import EvidenceRecord, HttpError, Snapshots, days_since, error_record, http, paginate

CONTROLS = ["CF-10", "CF-11", "CF-12", "CF-13", "CF-14"]
SCOPES = "okta.users.read okta.policies.read okta.roles.read"
DEFAULT_PASSWORD = {"min_length": 12, "max_lockout_attempts": 10, "min_history": 4, "require_complexity": True}


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def client_assertion(client_id: str, private_key_pem: str, token_url: str, kid: str | None = None) -> str:
    """RS256-signed JWT proving we hold the service app's private key (RFC 7523)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    header = {"alg": "RS256", "typ": "JWT", **({"kid": kid} if kid else {})}
    now = int(time.time())
    claims = {"iss": client_id, "sub": client_id, "aud": token_url, "iat": now, "exp": now + 300, "jti": str(uuid.uuid4())}
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}".encode()
    key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input.decode()}.{_b64(sig)}"


class DPoP:
    """OAuth 2.0 Demonstrating Proof-of-Possession (RFC 9449).

    Okta turns DPoP on by default for new service apps. Each request carries a fresh proof signed
    by a key that exists only for this run, so a stolen access token is useless on its own.
    """

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.key = ec.generate_private_key(ec.SECP256R1())
        n = self.key.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "x": _b64(n.x.to_bytes(32, "big")), "y": _b64(n.y.to_bytes(32, "big"))}

    def proof(self, method: str, url: str, nonce: str | None = None, access_token: str | None = None) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        htu = url.split("?", 1)[0].split("#", 1)[0]
        claims = {"htm": method, "htu": htu, "iat": int(time.time()), "jti": str(uuid.uuid4())}
        if nonce:
            claims["nonce"] = nonce
        if access_token:
            claims["ath"] = _b64(hashlib.sha256(access_token.encode()).digest())
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk}
        signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}".encode()
        r, s = decode_dss_signature(self.key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        return f"{signing_input.decode()}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


class OktaClient:
    def __init__(self, domain: str, env: dict):
        self.base = f"https://{domain}"
        self.dpop: DPoP | None = None
        if env.get("OKTA_CLIENT_ID") and env.get("OKTA_PRIVATE_KEY"):
            token_url = f"{self.base}/oauth2/v1/token"

            def body():
                return urllib.parse.urlencode({
                    "grant_type": "client_credentials", "scope": SCOPES,
                    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    "client_assertion": client_assertion(env["OKTA_CLIENT_ID"], env["OKTA_PRIVATE_KEY"], token_url,
                                                         env.get("OKTA_KEY_ID")),
                }).encode()
            form = {"Content-Type": "application/x-www-form-urlencoded"}
            dpop = DPoP()
            try:
                tok, _, _ = http(token_url, {**form, "DPoP": dpop.proof("POST", token_url)}, "POST", body())
            except HttpError as e:
                if "use_dpop_nonce" not in e.body:
                    raise
                nonce = e.headers.get("dpop-nonce") or e.headers.get("DPoP-Nonce")
                tok, _, _ = http(token_url, {**form, "DPoP": dpop.proof("POST", token_url, nonce)}, "POST", body())
            self.token = tok["access_token"]
            if tok.get("token_type", "").lower() == "dpop":
                self.dpop = dpop
                self.auth = "OAuth service app (private-key JWT + DPoP, read-only scopes)"
            else:
                self.auth = "OAuth service app (private-key JWT, read-only scopes)"
        elif env.get("OKTA_API_TOKEN"):
            self.token = None
            self.auth = "API token"
            self._static = {"Authorization": f"SSWS {env['OKTA_API_TOKEN']}"}
        else:
            raise RuntimeError("Set OKTA_CLIENT_ID + OKTA_PRIVATE_KEY (recommended) or OKTA_API_TOKEN")

    def headers(self, url: str, method: str = "GET") -> dict:
        if self.token is None:
            return self._static
        if self.dpop:
            return {"Authorization": f"DPoP {self.token}", "DPoP": self.dpop.proof(method, url, access_token=self.token)}
        return {"Authorization": f"Bearer {self.token}"}

    def get(self, path: str):
        url = self.base + path
        return http(url, self.headers(url))[0]

    def get_all(self, path: str):
        return paginate(self.base + path, self.headers)


# Which raw data each control needs. If a section can't be read, only the controls that need it
# are marked "not verified"; the rest still run.
NEEDS = {"CF-10": ["password_policies"], "CF-11": ["users", "user_factors"], "CF-12": ["users"],
         "CF-13": ["users", "user_roles"], "CF-14": ["access_policies"]}

HINTS = {
    "user_roles": "Listing admin roles needs more than Read-Only Administrator. Give the service app a custom admin "
                  "role with the 'View roles, resources, and admin assignments' permission (see evidence/README.md).",
}


def snapshot_org(c: OktaClient, snaps: Snapshots) -> tuple[dict, dict]:
    """Returns (data, errors). Each section is read independently so one missing permission
    doesn't hide the evidence that could be collected."""
    base, data, errors = c.base, {}, {}

    def section(name, fn):
        try:
            data[name] = fn()
        except Exception as e:  # noqa: BLE001
            hint = HINTS.get(name, "")
            errors[name] = f"{str(e)[:220]}{(' ' + hint) if hint else ''}"

    def password_policies():
        pw = [{"id": p["id"], "name": p.get("name"), "status": p.get("status"), "priority": p.get("priority"),
               "settings": (p.get("settings") or {}).get("password")} for p in c.get_all("/api/v1/policies?type=PASSWORD")]
        snaps.save("password_policies", pw, f"GET {base}/api/v1/policies?type=PASSWORD")
        return pw

    def users():
        raw = c.get_all("/api/v1/users?limit=200")
        # Data minimisation: login, status and dates only. No names, phone numbers or other profile data.
        slim = [{"id": u["id"], "login": (u.get("profile") or {}).get("login"), "status": u.get("status"),
                 "created": u.get("created"), "lastLogin": u.get("lastLogin"), "activated": u.get("activated")} for u in raw]
        snaps.save("users", slim, f"GET {base}/api/v1/users?limit=200")
        return slim

    def user_factors():
        factors = {}
        for u in data.get("users", []):
            if u["status"] in ("ACTIVE", "PASSWORD_EXPIRED", "LOCKED_OUT", "RECOVERY"):
                fs = c.get(f"/api/v1/users/{u['id']}/factors") or []
                factors[u["id"]] = [{"factorType": f.get("factorType"), "provider": f.get("provider"),
                                     "status": f.get("status")} for f in fs]
        snaps.save("user_factors", factors, f"GET {base}/api/v1/users/{{id}}/factors (each active user)")
        return factors

    def user_roles():
        roles = {}
        for u in data.get("users", []):
            roles[u["id"]] = [r.get("type") for r in (c.get(f"/api/v1/users/{u['id']}/roles") or [])]
        snaps.save("user_roles", roles, f"GET {base}/api/v1/users/{{id}}/roles (each user)")
        return roles

    def access_policies():
        access = []
        for p in c.get_all("/api/v1/policies?type=ACCESS_POLICY"):
            rules = c.get(f"/api/v1/policies/{p['id']}/rules") or []
            access.append({"id": p["id"], "name": p.get("name"), "status": p.get("status"), "rules": [{
                "name": r.get("name"), "status": r.get("status"),
                "access": ((r.get("actions") or {}).get("appSignOn") or {}).get("access"),
                "factorMode": (((r.get("actions") or {}).get("appSignOn") or {}).get("verificationMethod") or {}).get("factorMode"),
            } for r in rules]})
        snaps.save("access_policies", access, f"GET {base}/api/v1/policies?type=ACCESS_POLICY + /rules")
        return access

    section("password_policies", password_policies)
    section("users", users)
    if "users" in data:
        section("user_factors", user_factors)
        section("user_roles", user_roles)
    section("access_policies", access_policies)
    return data, errors


# ---------------- control tests ----------------

def test_cf10(org, s, srefs, now, cfg) -> EvidenceRecord:
    std = {**DEFAULT_PASSWORD, **(cfg.get("password") or {})}
    rows = []
    for p in s["password_policies"]:
        if p.get("status") != "ACTIVE":
            continue
        st = p.get("settings") or {}
        cx, age, lock = st.get("complexity", {}), st.get("age", {}), st.get("lockout", {})
        complex_ok = all((cx.get(k) or 0) >= 1 for k in ("minLowerCase", "minUpperCase", "minNumber")) \
            if std["require_complexity"] else True
        lock_n = lock.get("maxAttempts") or 0
        checks = {
            "min_length": (cx.get("minLength") or 0) >= std["min_length"],
            "complexity": complex_ok,
            "history": (age.get("historyCount") or 0) >= std["min_history"],
            "lockout": 0 < lock_n <= std["max_lockout_attempts"],
        }
        rows.append({"policy": p.get("name"), "min_length": cx.get("minLength"), "complexity": complex_ok,
                     "history": age.get("historyCount"), "lockout_after": lock_n or "never",
                     "gaps": ", ".join(k for k, v in checks.items() if not v) or "none", "_ok": all(checks.values())})
    bad = [r for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-10", "okta", org, "fail" if bad or not rows else "pass",
                          f"{len(rows)} active password polic{'ies' if len(rows) != 1 else 'y'}; {len(bad)} below standard "
                          f"(length ≥{std['min_length']}, history ≥{std['min_history']}, lockout ≤{std['max_lockout_attempts']}).",
                          ["policy", "min_length", "complexity", "history", "lockout_after", "gaps"], rows, std,
                          srefs("password_policies"), now.isoformat(timespec="seconds"))


def test_cf11(org, s, srefs, now, cfg) -> EvidenceRecord:
    rows = []
    for u in s["users"]:
        if u["id"] not in s["user_factors"]:          # factors are read for every active user
            continue
        fs = [f for f in s["user_factors"].get(u["id"], []) if f.get("status") == "ACTIVE" and f.get("factorType") != "password"]
        rows.append({"user": u["login"], "status": u["status"], "mfa_factors": ", ".join(sorted({f["factorType"] for f in fs})) or "none",
                     "_ok": bool(fs)})
    missing = [r for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-11", "okta", org, "fail" if missing else "pass",
                          f"{len(rows) - len(missing)} of {len(rows)} active users enrolled in MFA"
                          + (f"; not enrolled: {', '.join(r['user'] for r in missing)}." if missing else "."),
                          ["user", "status", "mfa_factors"], rows, {}, srefs("users", "user_factors"),
                          now.isoformat(timespec="seconds"))


def test_cf12(org, s, srefs, now, cfg) -> EvidenceRecord:
    limit = int(cfg.get("inactive_days", 90))
    rows = []
    for u in s["users"]:
        if u["status"] != "ACTIVE":
            continue
        last = u.get("lastLogin")
        idle = days_since(last, now) if last else days_since(u.get("activated") or u.get("created"), now)
        rows.append({"user": u["login"], "last_login": (last or "never")[:10], "days_inactive": idle,
                     "_ok": idle is None or idle <= limit})
    stale = [r for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-12", "okta", org, "fail" if stale else "pass",
                          f"{len(stale)} of {len(rows)} active users inactive for more than {limit} days.",
                          ["user", "last_login", "days_inactive"], rows, {"inactive_days": limit}, srefs("users"),
                          now.isoformat(timespec="seconds"))


def test_cf13(org, s, srefs, now, cfg) -> EvidenceRecord:
    limit = int(cfg.get("max_super_admins", 3))
    login = {u["id"]: u["login"] for u in s["users"]}
    rows = [{"user": login.get(uid, uid), "roles": ", ".join(r) or "none", "super_admin": "SUPER_ADMIN" in r}
            for uid, r in s["user_roles"].items() if r]
    supers = [r for r in rows if r["super_admin"]]
    over = len(supers) > limit
    for r in rows:
        r["_ok"] = not (over and r["super_admin"])
    return EvidenceRecord("CF-13", "okta", org, "fail" if over else "pass",
                          f"{len(supers)} super admin{'s' if len(supers) != 1 else ''} (limit {limit}); "
                          f"{len(rows)} user{'s hold' if len(rows) != 1 else ' holds'} an admin role.",
                          ["user", "roles", "super_admin"], rows, {"max_super_admins": limit}, srefs("users", "user_roles"),
                          now.isoformat(timespec="seconds"))


def test_cf14(org, s, srefs, now, cfg) -> EvidenceRecord:
    rows = []
    for p in s["access_policies"]:
        if p.get("status") != "ACTIVE":
            continue
        for r in p["rules"]:
            if r.get("status") != "ACTIVE" or r.get("access") != "ALLOW":
                continue
            rows.append({"policy": p["name"], "rule": r["name"], "factor_mode": r.get("factorMode") or "unknown",
                         "_ok": r.get("factorMode") == "2FA"})
    weak = [r for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-14", "okta", org, "fail" if weak else "pass",
                          f"{len(rows)} active allow rule{'s' if len(rows) != 1 else ''}; {len(weak)} allow sign-in with one factor.",
                          ["policy", "rule", "factor_mode"], rows, {}, srefs("access_policies"), now.isoformat(timespec="seconds"))


TESTS = [test_cf10, test_cf11, test_cf12, test_cf13, test_cf14]


def collect(cfg: dict, root, now: datetime, env: dict, client: OktaClient | None = None) -> list[EvidenceRecord]:
    org = cfg.get("domain") or env.get("OKTA_DOMAIN")
    if not org:
        return []
    snaps = Snapshots(root, "okta", org)
    try:
        client = client or OktaClient(org, env)
        s, errors = snapshot_org(client, snaps)
    except Exception as e:  # noqa: BLE001
        return [error_record(c, "okta", org, e, now) for c in CONTROLS]
    # Completeness: every Okta org has at least one active user and one super admin (whoever set it up).
    # Seeing none means the credential can't see the population, so those tests prove nothing.
    if "users" in s and not any(u["status"] == "ACTIVE" for u in s["users"]):
        errors["users"] = ("The API returned no active users. Every org has at least one, so the service app "
                           "can't see the user population (check that it still has the Read-Only Administrator role).")
        s.pop("users")
    if "user_roles" in s and not any("SUPER_ADMIN" in r for r in s["user_roles"].values()):
        errors["user_roles"] = ("No super administrator is visible, but every org has at least one, so admin "
                                "role assignments can't be read with the current permissions.")
        s.pop("user_roles")
    out = []
    for t in TESTS:
        cid = t.__name__.replace("test_cf", "CF-")
        missing = [n for n in NEEDS[cid] if n not in s]
        if missing:
            why = errors.get(missing[0], f"{missing[0]} could not be read")
            out.append(error_record(cid, "okta", org, RuntimeError(f"{missing[0]}: {why}"), now))
            continue
        try:
            out.append(t(org, s, snaps.refs, now, cfg))
        except Exception as e:  # noqa: BLE001
            out.append(error_record(t.__name__.replace("test_cf", "CF-"), "okta", org, e, now))
    return out

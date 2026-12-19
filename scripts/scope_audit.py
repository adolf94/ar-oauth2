#!/usr/bin/env python3
"""
AR-OAuth scope pre-flight audit (Plan 2 / T8) — "will fail-closed enforcement
break any live client?"

Scope granting is fail-closed since Plan 2 (docs/plans/ar-auth-scope-work/):
an authorize/token request scope must be defined in ApplicationScopes, on the
client's AllowedScopes, and (for user flows) assigned/admin-approved/trusted.
This read-only audit reports, grouped, everything in the current data that
would fail the scope policy (defined + trust where cross-app + assignment
rules; AllowedScopes is no longer enforced anywhere — a definition on the
requesting client, or an approved trust, is the opt-in):

  1. in_use             — scopes present on AuthCodes / live Tokens that would
                          fail the user-flow policy today (undefined,
                          unassigned, client-only in a user token, no trust,
                          malformed).
  2. pats               — PAT scopes with no definition anywhere, or whose
                          definition forbids PAT use (AllowPat=false).

Exit code: 0 = clean, 1 = findings (use as a deploy gate).

Connection (same conventions as token_audit.py / migrate.py):
  COSMOS_CONNECTION_STRING   AccountEndpoint=...;AccountKey=...
                             (default: local emulator — loud warning printed)
  COSMOS_DATABASE_NAME       default "ArAuth"

Usage:
  COSMOS_CONNECTION_STRING=... python scope_audit.py
"""

import os
import sys

try:
    from azure.cosmos import CosmosClient
except ImportError:
    CosmosClient = None  # pure audit() still usable (and tested) without it

EMULATOR_CONN = (
    "AccountEndpoint=https://localhost:8081/;"
    "AccountKey=C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw=="
)

STANDARD_SCOPES = {"openid", "profile", "email", "offline_access"}

CONTAINERS = {
    "clients": "Clients",
    "scopes": "ApplicationScopes",
    "trusts": "CrossAppTrusts",
    "assignments": "UserClientScopes",
    "users": "Users",
    "auth_codes": "AuthCodes",
    "tokens": "Tokens",
    "pats": "PersonalAccessTokens",
}


def parse_api(scope):
    """'api://<target>/<name>' -> (target, name); None if malformed/not api."""
    if not scope.startswith("api://"):
        return None
    rest = scope[len("api://"):]
    sep = rest.find("/")
    if sep <= 0 or sep == len(rest) - 1:
        return None
    return rest[:sep], rest[sep + 1:]


def split_scopes(raw):
    return (raw or "").split()


class Data:
    """Indexed view over the raw container documents."""

    def __init__(self, raw):
        self.raw = raw
        self.clients = {c["ClientId"]: c for c in raw.get("clients", [])}
        self.defs = {(s["ClientId"], s["Name"]): s for s in raw.get("scopes", [])}
        self.trusts = [t for t in raw.get("trusts", []) if t.get("IsApproved")]
        self.assignments = {
            (a["UserId"], a["ClientId"], a["Scope"]) for a in raw.get("assignments", [])
        }
        # EF Cosmos serializes the key as native "id" on Users (no "Id" property case).
        self.user_roles = {(u.get("Id") or u.get("id")): u.get("Roles") or [] for u in raw.get("users", [])}
        self.user_emails = {
            (u.get("Id") or u.get("id")): u.get("Email") or (u.get("Id") or u.get("id"))
            for u in raw.get("users", [])
        }

    def user_label(self, user_id):
        """Email for display in findings; falls back to the raw id (e.g. deleted users)."""
        return self.user_emails.get(user_id, user_id)

    def definition(self, client_id, name):
        return self.defs.get((client_id, name))

    def has_trust(self, requesting, target, name):
        return any(
            t["RequestingClientId"] == requesting
            and t["TargetClientId"] == target
            and t["ScopeName"] == name
            for t in self.trusts
        )

    def is_assigned(self, user_id, client_id, *forms):
        return any((user_id, client_id, f) in self.assignments for f in forms)


def classify_user_scope(data, client_id, user_id, scope):
    """Mirror ScopePolicyService user-flow rules. Returns rejection reason or None."""
    if scope in STANDARD_SCOPES:
        return None

    parsed = parse_api(scope)
    if scope.startswith("api://") and parsed is None:
        return "malformed api:// scope"

    if parsed is not None:
        target, name = parsed
        if target == client_id:
            definition = data.definition(client_id, name)
            if definition is None:
                return "undefined scope"
            if definition.get("IsClientOnly"):
                return "client-only scope cannot be granted in a user flow"
            if data.is_assigned(user_id, client_id, name, scope) or definition.get("IsAdminApproved"):
                return None
            return "user is not assigned this scope"
        # cross-app
        if not data.has_trust(client_id, target, name):
            return "no approved trust for this scope"
        definition = data.definition(target, name)
        if definition is None:
            return "undefined scope"
        # No allowlist check anywhere (mirrors policy): definition/trust is the opt-in.
        if (
            data.is_assigned(user_id, target, name, scope)
            or definition.get("IsClientOnly")
            or "admin" in data.user_roles.get(user_id, [])
        ):
            return None
        return "user is not assigned this scope"

    # plain scope
    definition = data.definition(client_id, scope)
    if definition is None:
        return "undefined scope"
    if definition.get("IsClientOnly"):
        return "client-only scope cannot be granted in a user flow"
    if data.is_assigned(user_id, client_id, scope) or definition.get("IsAdminApproved"):
        return None
    return "user is not assigned this scope"


def audit(raw):
    """Pure audit over raw container documents -> findings report dict."""
    data = Data(raw)
    report = {
        "in_use": [],
        "pats": [],
    }

    # 1. In-use scopes that would fail the user-flow policy (grouped).
    usage = {}  # (client, scope, reason) -> {"sources": set, "users": set}
    sources = [
        ("auth_code", raw.get("auth_codes", [])),
        ("live_token", [t for t in raw.get("tokens", []) if not t.get("RotatedAt")]),
    ]
    for source_name, rows in sources:
        for row in rows:
            for scope in split_scopes(row.get("Scopes")):
                reason = classify_user_scope(
                    data, row.get("ClientId", ""), row.get("UserId", ""), scope)
                if reason:
                    key = (row.get("ClientId", ""), scope, reason)
                    hit = usage.setdefault(key, {"sources": set(), "users": set()})
                    hit["sources"].add(source_name)
                    hit["users"].add(row.get("UserId", ""))
    for (client_id, scope, reason), hit in sorted(usage.items()):
        report["in_use"].append({
            "client": client_id,
            "scope": scope,
            "reason": reason,
            "sources": sorted(hit["sources"]),
            "users": sorted(data.user_label(u) for u in hit["users"] if u),
        })

    # 2. PAT scopes: undefined anywhere, or definition forbids PAT use.
    for pat in raw.get("pats", []):
        for scope in split_scopes(pat.get("Scopes")):
            if scope in STANDARD_SCOPES:
                continue
            reason = _pat_reason(data, scope)
            if reason:
                report["pats"].append({
                    "pat": pat.get("Name", pat.get("Id", "")),
                    "user": data.user_label(pat.get("UserId", "")),
                    "scope": scope,
                    "reason": reason,
                })

    report["has_findings"] = any(report[k] for k in ("in_use", "pats"))
    return report


def _pat_reason(data, scope):
    parsed = parse_api(scope)
    if scope.startswith("api://") and parsed is None:
        return "malformed api:// scope"
    if parsed is not None:
        target, name = parsed
        definition = data.definition(target, name)
    else:
        # PATs have no owning client; a bare scope resolves if any client defines it.
        definition = next((d for (cid, n), d in data.defs.items() if n == scope), None)
    if definition is None:
        return "undefined scope"
    if not definition.get("AllowPat"):
        return "scope does not allow PAT use"
    return None


def fetch_all(database):
    raw = {}
    for key, container_name in CONTAINERS.items():
        container = database.get_container_client(container_name)
        raw[key] = list(container.query_items("SELECT * FROM c", enable_cross_partition_query=True))
    return raw


def print_report(report):
    sections = [
        ("1. In-use scopes that would fail the policy", report["in_use"]),
        ("2. PAT scopes undefined / not AllowPat", report["pats"]),
    ]
    for title, findings in sections:
        print(f"\n{title}: {len(findings)}")
        for f in findings:
            print(f"  {f}")


def main():
    if CosmosClient is None:
        print("Error: azure-cosmos is missing. Run: pip install -r scripts/requirements.txt")
        return 2

    conn = os.environ.get("COSMOS_CONNECTION_STRING")
    if not conn:
        conn = EMULATOR_CONN
        print("WARNING: COSMOS_CONNECTION_STRING not set — using the LOCAL EMULATOR (local-dev data only).", file=sys.stderr)

    db_name = os.environ.get("COSMOS_DATABASE_NAME", "ArAuth")
    client = CosmosClient.from_connection_string(conn)
    database = client.get_database_client(db_name)

    raw = fetch_all(database)
    report = audit(raw)
    print_report(report)

    if report["has_findings"]:
        print("\nRESULT: FINDINGS — resolve before deploying fail-closed enforcement.", file=sys.stderr)
        return 1
    print("\nRESULT: CLEAN — no findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

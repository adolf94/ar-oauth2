"""Offline test for scope_audit.py — pure audit() over fixture documents, no Cosmos.

Fixture scenario (Plan 2 / T8 pre-flight):
  client trillium, AllowedScopes references a garbage api scope, an undefined
  plain scope, and a cross-app scope with no trust; an issued auth code carries
  undefined scopes; a live refresh token carries a cross-app scope the user is
  not assigned; a PAT carries a non-AllowPat scope and an undefined scope; an
  admin-approved scope is not allowlisted (auto-mint loss); a client-only scope
  is not allowlisted (client-credentials narrowing).
"""
import importlib.util

SCRIPT = "/mnt/lfs/Users/adolf/source/repos/ar-auth/scripts/scope_audit.py"
spec = importlib.util.spec_from_file_location("scope_audit", SCRIPT)
sa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sa)


def fixture():
    return {
        "clients": [
            {
                "ClientId": "trillium",
                "AllowedScopes": [
                    "openid",
                    "api://trillium/user",
                    "api://trillium/garbage",
                    "bogus-plain",
                    "api://notesapp/read",
                    "api://notesapp/write",
                ],
            },
            {"ClientId": "notesapp", "AllowedScopes": ["openid"]},
        ],
        "scopes": [
            {"ClientId": "trillium", "Name": "user", "IsAdminApproved": True, "IsClientOnly": False, "AllowPat": False},
            {"ClientId": "trillium", "Name": "extra", "IsAdminApproved": True, "IsClientOnly": False, "AllowPat": True},
            {"ClientId": "trillium", "Name": "svc", "IsAdminApproved": False, "IsClientOnly": True, "AllowPat": False},
            {"ClientId": "notesapp", "Name": "read", "IsAdminApproved": False, "IsClientOnly": False, "AllowPat": True},
        ],
        "trusts": [
            {"RequestingClientId": "trillium", "TargetClientId": "notesapp", "ScopeName": "read", "IsApproved": True},
        ],
        "assignments": [
            {"UserId": "user-1", "ClientId": "trillium", "Scope": "user"},
        ],
        "users": [
            {"id": "user-1", "Email": "ada@example.com", "Roles": []},
            {"id": "user-2", "Email": "bob@example.com", "Roles": []},
        ],
        "auth_codes": [
            {"ClientId": "trillium", "UserId": "user-1",
             "Scopes": "openid api://trillium/user api://trillium/garbage manage:notes"},
        ],
        "tokens": [
            {"ClientId": "trillium", "UserId": "user-2", "Scopes": "openid api://notesapp/read", "RotatedAt": None},
            # tombstone — must be ignored by the usage scan
            {"ClientId": "trillium", "UserId": "user-2", "Scopes": "openid api://trillium/garbage", "RotatedAt": "2026-01-01T00:00:00Z"},
        ],
        "pats": [
            {"Id": "pat1", "Name": "ci", "UserId": "user-1",
             "Scopes": "api://trillium/user api://trillium/nope"},
        ],
    }


def reasons(findings):
    return {(f["scope"], f["reason"]) for f in findings}


def test_sections_a_allowlist_undefined():
    report = sa.audit(fixture())
    got = reasons(report["allowlist"])
    assert ("api://trillium/garbage", "undefined scope") in got
    assert ("bogus-plain", "undefined scope") in got
    # no definition and no trust for notesapp/write -> undefined (definition checked first)
    assert ("api://notesapp/write", "undefined scope") in got
    # everything else on the allowlist is fine
    assert len(report["allowlist"]) == 3


def test_section_b_in_use_scopes_failing_policy():
    report = sa.audit(fixture())
    got = reasons(report["in_use"])
    assert ("api://trillium/garbage", "undefined scope") in got
    assert ("manage:notes", "undefined scope") in got
    assert ("api://notesapp/read", "user is not assigned this scope") in got
    # the assigned self scope on the auth code passes; tombstone garbage does
    # not create a second garbage source beyond the auth code
    garbage = [f for f in report["in_use"] if f["scope"] == "api://trillium/garbage"]
    assert garbage[0]["sources"] == ["auth_code"]
    # findings resolve user ids to emails
    assert garbage[0]["users"] == ["ada@example.com"]
    unassigned = [f for f in report["in_use"] if f["scope"] == "api://notesapp/read"][0]
    assert unassigned["users"] == ["bob@example.com"]


def test_section_c_admin_approved_implicit_not_allowlisted():
    report = sa.audit(fixture())
    scopes = {f["scope"] for f in report["admin_approved_implicit"]}
    assert scopes == {"api://trillium/extra"}


def test_section_d_client_only_not_allowlisted():
    report = sa.audit(fixture())
    scopes = {f["scope"] for f in report["client_only_not_allowlisted"]}
    assert scopes == {"api://trillium/svc"}


def test_pats_flagged():
    report = sa.audit(fixture())
    got = {(f["scope"], f["reason"]) for f in report["pats"]}
    assert ("api://trillium/nope", "undefined scope") in got
    assert ("api://trillium/user", "scope does not allow PAT use") in got
    assert all(f["user"] == "ada@example.com" for f in report["pats"])


def test_cross_scope_allowlist_not_required():
    # user-1 assigned on notesapp; scope not on trillium's allowlist anymore,
    # but trust + definition + assignment suffice (policy decision revised at T8).
    data = fixture()
    data["clients"][0]["AllowedScopes"].remove("api://notesapp/read")
    data["assignments"].append({"UserId": "user-1", "ClientId": "notesapp", "Scope": "read"})
    data["tokens"].append(
        {"ClientId": "trillium", "UserId": "user-1", "Scopes": "api://notesapp/read", "RotatedAt": None})
    report = sa.audit(data)
    assert not [f for f in report["in_use"] if f["scope"] == "api://notesapp/read" and "ada@example.com" in f["users"]]


def test_clean_fixture_has_no_findings():
    clean = {
        "clients": [{"ClientId": "app", "AllowedScopes": ["openid", "api://app/user"]}],
        "scopes": [{"ClientId": "app", "Name": "user", "IsAdminApproved": True, "IsClientOnly": False, "AllowPat": True}],
        "trusts": [],
        "assignments": [{"UserId": "u1", "ClientId": "app", "Scope": "user"}],
        "users": [{"id": "u1", "Email": "ada@example.com", "Roles": []}],
        "auth_codes": [{"ClientId": "app", "UserId": "u1", "Scopes": "openid api://app/user"}],
        "tokens": [],
        "pats": [],
    }
    report = sa.audit(clean)
    assert report["has_findings"] is False
    for key in ("allowlist", "in_use", "admin_approved_implicit", "client_only_not_allowlisted", "pats"):
        assert report[key] == [], key


if __name__ == "__main__":
    test_sections_a_allowlist_undefined()
    test_section_b_in_use_scopes_failing_policy()
    test_section_c_admin_approved_implicit_not_allowlisted()
    test_section_d_client_only_not_allowlisted()
    test_pats_flagged()
    test_cross_scope_allowlist_not_required()
    test_clean_fixture_has_no_findings()
    print("all scope_audit tests passed")

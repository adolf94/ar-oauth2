# Plan 2 — Fail-closed scope enforcement (authorize + token issuance)

## Problem

Two stacked holes let undefined scopes get minted onto user access tokens:

### Hole 1 — Self-referencing scope bypass

`backend/Services/TokenService.cs:66–76` (`GenerateAccessToken`):

```csharp
// Self-referencing scope: api://<clientId>/scope where clientId == requesting client
// No cross-app trust record exists for self; allow it directly.
if (qsTargetClientId == client.ClientId)
{
    ...
    validatedCrossScopes.Add(qs);   // granted. No DB lookup of any kind.
    continue;
}
```

`continue` skips **both** gates that cross-app scopes pass (trust record at line 79, user-assignment/admin/client-only checks at lines 86–99). Result: every user logging into a client gets all of its own `api://` scopes, including scopes that don't exist in `ApplicationScopes` at all. `api://trillium/garbage` → minted as `scope` + `ClaimTypes.Role` claims, unconditionally.

The only pre-filter (lines 49–51) *removes* a scope only if it exists **and** is `IsClientOnly` — a nonexistent scope fails neither condition.

### Hole 2 — Verbatim scope propagation

All five auth-code creation paths write `request.scope` into the code with **zero validation** — not against `ApplicationScopes`, not against `Client.AllowedScopes` (that field is admin-CRUD-only; never read for enforcement), not through `IsScopeAuthorizedAsync`:

- `AuthorizeFunction.cs:83–91` (skip_prompt auto-login)
- `LoginFunction.cs:94–102`
- `GoogleOAuthFunction.cs:315`
- `PasskeyFunction.cs:103`
- `TelegramOAuthFunction.cs:344`

Then the token endpoint trusts code-borne scopes wholesale (`TokenFunction.cs:230/311`):

```csharp
if (authorizedByCode.Contains(s) || await _tokenService.IsScopeAuthorizedAsync(user, client, s))
```

So even plain nonexistent scopes (no `api://` prefix) get minted if the client put them in its authorize URL.

### What is already fail-closed (for contrast)

- Cross-app `api://` scopes (target ≠ requesting client): trust gate `trust.Matches(qs)` compares against actual trust records' scope names → nonexistent scopes stripped at line 112.
- Plain scopes requested *outside* a code: `IsScopeAuthorizedAsync` fallback requires a real `UserClientScopes` row or an `IsAdminApproved` scope definition.

### Related inconsistency

`IsScopeAuthorizedAsync` (`TokenService.cs:547`) has **no self-reference case**: without a literal self→self trust row it returns *false* for `api://self/x`, while `GenerateAccessToken` returns *true* unconditionally. The two policy implementations must converge.

## Locked decisions

1. Unknown/undefined scope → reject the whole request with `error=invalid_scope` (RFC 6749 §4.1.2.1 redirect at authorize; `invalid_scope` JSON at token). No silent filtering.
2. `Client.AllowedScopes` is **not** enforced. **Revised twice at T8 pre-flight:** cross-app exempted first (approved `CrossAppTrust` = opt-in), then plain/self (definition on the requesting client = opt-in). Prod allowlists were never maintained beyond standard OIDC scopes; the field is vestigial.
3. Code-borne scopes are **re-validated at the token endpoint**. The `authorizedByCode`/`authorizedByToken` short-circuits are removed. This makes scope revocation effective at next refresh (refresh re-issues access + ID tokens).
4. **Fail-closed from day one** — no warn-only rollout period.
5. **Partial grant (added post-T8):** at authorize/token gates, a request with multiple scopes proceeds with the granted subset when at least one requested `api://` scope passes; whole-request `invalid_scope` only when api scopes were requested and none passed. Dropped scopes are logged; auth codes store only granted scopes.

## Work items

### A. Shared scope-policy validator (new)

A single function, e.g. `ValidateRequestedScopes(user, client, requested[]) → (granted[], errors[])`, living in `TokenService` or its own service. Used by **all** authorize paths and both token paths (per decision 3).

Rules:

| Scope kind | Rule |
|---|---|
| `openid`, `profile`, `email`, `offline_access` | Always allowed |
| `api://<self>/<name>` (self-referencing) | Must exist in `ApplicationScopes` **and** be on client's `AllowedScopes` **and** (user has `UserClientScopes` assignment **or** scope is `IsAdminApproved`). `IsClientOnly` scopes are **rejected** in user auth-code flows (today they'd be stripped silently later — make it a reject). |
| `api://<target>/<name>` (cross-app) | Must exist, have an approved `CrossAppTrust`, and pass the existing user-assignment/admin/client-only checks. No `AllowedScopes` requirement (trust supersedes; T8 revision). |
| Plain scope | Must exist in `ApplicationScopes` for this client, be on `AllowedScopes`, and pass the existing `IsScopeAuthorizedAsync` checks. |

This function replaces the divergent logic in `GenerateAccessToken`'s self-referencing branch and fixes `IsScopeAuthorizedAsync`'s missing self-reference case (single source of truth for the policy).

### B. Authorize-boundary enforcement

All five `CreateAuthCodeAsync` call sites call the validator **before** writing the code. On any error → `error=invalid_scope` (redirect with `error`/`error_description`/`state` per RFC 6749 §4.1.2.1) instead of minting a code. Prototype mode (`AuthorizeFunction.cs:54`, `isPrototype=true`) **still validates** — prototypes must not mint arbitrary scopes either.

### C. Token-issuance backstop

- `GenerateAccessToken` / `GenerateClientAccessToken` re-validate; anything ungrantable is dropped from the token and logged (defense in depth — the issuance layer never mints what the policy would reject).
- Remove the `authorizedByCode.Contains(s)` / `authorizedByToken.Contains(s)` short-circuits at `TokenFunction.cs:230/311`; all scopes go through the validator.
- Performance note: this adds DB checks per token/refresh call. Acceptable per decision 3; batch the queries (load assignments/trusts/scopes once per request, not per scope — `GenerateAccessToken` already loads `clientScopes` and `trusts` this way; extend that pattern).

### D. Pre-flight data check (before deploy)

Fail-closed from day one means any client currently requesting an undefined or unallowlisted scope breaks at deploy. Before flipping on:

- Enumerate all clients' `AllowedScopes` and recent auth-code/token `Scopes` values vs. defined `ApplicationScopes` rows and `CrossAppTrusts`.
- Define missing scope rows or fix client configs (admin UI: `AdminClientEndpoints.cs` manages `AllowedScopes`).
- Known-good baseline: Trilium requests `openid profile email api://trillium/user` — `api://trillium/user` must exist as an `ApplicationScopes` row for client `trillium` and be on Trilium's `AllowedScopes`, or Trilium logins fail.

### E. Tests (new `backend.Tests` project)

No backend test project exists today; this is the seed. Decision-table unit tests for the validator:

- Unknown/undefined scope → reject
- Self-referencing: assigned ✓ / admin-approved ✓ / `IsClientOnly` ✗ / unassigned ✗ / nonexistent ✗
- Cross-app: trusted+assigned ✓ / trusted+unassigned ✗ / untrusted ✗ / nonexistent ✗
- Plain: assigned ✓ / admin-approved ✓ / client-only-in-user-flow ✗ / nonexistent ✗
- `AllowedScopes` gate: defined but not allowlisted ✗
- Standard OIDC scopes always ✓

Plus an integration-ish test that an auth code can no longer carry an unvalidated scope through to `GenerateAccessToken`.

### F. Smoke tests post-deploy

Trilium + Immich logins; confirm valid scopes flow exactly as before, and that an intentionally bogus scope in an authorize URL now returns `invalid_scope` instead of minting a token.

## Relationship to Plan 1

Plan 1 (ID-token `scope` claim) is independent and ships first. After C lands, the ID-token claim automatically reflects the tightened policy — revoked scopes disappear from the grant set at next refresh, which is what gives the claim its monitoring value.

## Risks

- **Client breakage at deploy** (mitigated by D — data pre-flight; decision 4 accepted this).
- **Perf on refresh** (re-validation per call — mitigated by batched queries in C).
- **Consent UX**: the SPA consent screen should stop offering/requesting scopes the validator would reject; verify frontend scope lists against `ApplicationScopes` during D.

## Subtasks

Broken down into 10 ordered tasks (T1–T10) across 3 phases, with checkpoints. Full checklist: [`tasks/todo.md`](../../../tasks/todo.md).

| # | Task | Size | Depends |
|---|------|------|---------|
| T1 | Test infra (EF InMemory fail-fast check) + `IScopePolicy` seam | M | — |
| T2 | Plain-scope policy | S | T1 |
| T3 | Self-referencing `api://` policy (kills the bypass at TokenService.cs:66–76) | S | T1 |
| T4 | Cross-app `api://` policy | S | T1 |
| — | **Checkpoint 1:** tests green, build clean, no divergent inline policy | | |
| T5 | Issuance backstop in `GenerateAccessToken`/`GenerateClientAccessToken` | M | T2–T4 |
| T6 | Authorize-boundary gate at all 5 `CreateAuthCodeAsync` call sites | M | T2–T4 |
| T7 | Token-endpoint re-validation (drop `authorizedByCode` short-circuits) | S | T5 |
| — | **Checkpoint 2:** bogus scope in auth code cannot mint a token; Trilium-shaped request passes | | |
| T8 | Pre-flight data audit script (`scripts/scope_audit.py`) | S | — (parallel) |
| T9 | Frontend consent-screen audit | S | — (parallel) |
| T10 | Deploy + Trilium/Immich smoke tests | S | T5–T8 |

Standing verification per task: `dotnet test backend/backend.sln` green, `dotnet build backend/backend.sln` clean.

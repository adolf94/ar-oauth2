# Plan 1 — Include granted scopes in the ID token

**Status: Implemented and tested.** Tests: `backend.Tests/TokenService/GenerateIdTokenTests.cs` (6 tests, run via `dotnet test backend/backend.sln`).

## Summary

ar-auth currently puts scopes only on the access token. ID tokens have no `scope` claim, which forces clients that need scope-gating (e.g. BFFs) to wrap/verify the token exchange separately. Adding the granted scopes to the ID token is a small, additive improvement (~10 lines).

## Changes

### 1. Interface — `backend/Services/ITokenService.cs:22`

```csharp
string GenerateIdToken(User user, Client client, string nonce = "", string? sid = null, string scopes = "");
```

Optional parameter keeps all call sites compiling even if one is missed (we update all three anyway).

### 2. Implementation — `backend/Services/TokenService.cs`, `GenerateIdToken` (line 502)

After the `sid` block (lines 528–531), add:

```csharp
// Only emit scope when non-empty, mirroring the nonce pattern: an empty
// claim invites strict-validator objections for no benefit. Reflects the
// scopes granted at issuance — observability only, not enforced here.
if (!string.IsNullOrEmpty(scopes))
{
    claims.Add(new Claim("scope", scopes));
}
```

Format notes:

- `grantedScopes` from `GenerateAccessToken` is already a single space-joined string (`TokenService.cs:203, 260`) — pass it through verbatim.
- Use **one** space-separated `scope` claim, matching the access token's format (`TokenService.cs:267`) and the discovery document's `claims_supported`. Do not emit repeated `scope` claims.
- Only emit when non-empty (same conditional pattern as `nonce` at line 518 and `sid` at line 528) so clients requesting no API scopes never see an empty claim.

### 3. Call sites — `backend/Endpoints/TokenFunction.cs`

Pass `scopes: grantedScopes` at all three `GenerateIdToken` calls; `grantedScopes` is already in scope from the adjacent `GenerateAccessToken` call in each case:

| Line | Call site | Context |
|------|-----------|---------|
| 249 | Authorization-code exchange | `grantedScopes` from line 243 |
| 333 | Refresh flow | `grantedScopes` from line 324; ID token already gated on `grantedScopes.Contains("openid")` at line 331 |
| 498 | PAT exchange | `grantedScopes` from line 489 |

No logic changes. Grep confirms there are no other callers of `GenerateIdToken`.

## Caveats (carry forward)

1. **Observability, not enforcement.** The claim documents what was granted; nothing server-side validates it. Stock third-party clients ignore unknown ID-token claims; actual access gating still requires Plan 2's fail-closed checks at code creation.
2. **Self-referencing scopes are granted to everyone** (see Plan 2). With this change, phantom/bypass-granted scopes will also surface in the ID token — Plan 1 makes the existing minting slightly more visible, it does not change it.
3. **Minor compat risk.** `scope` is not a registered ID-token claim; strict validators (oauth4webapi-based, e.g. Immich — see the nonce note at `TokenService.cs:515`) could object. The conditional-emit pattern mitigates this for clients requesting no API scopes. Smoke-test Trilium/Immich after rollout.

## Verification

1. `dotnet build backend/backend.csproj` — no backend test project exists; this is compile-checked plus the untouched `Ar.Auth.OpenId.Tests` client library.
2. Manual:
   - Auth-code flow → decode ID token → `scope` present when API scopes granted, absent when only `openid profile email`.
   - Refresh flow → re-issued ID token carries the refreshed grant set (so a revoked scope appears at next refresh).
   - PAT flow → ID token includes PAT grant scopes.
3. Smoke-test Trilium and Immich logins against the deployed instance.

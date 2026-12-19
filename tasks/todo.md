# ar-auth: Fail-closed scope enforcement — task list

Source plan: `docs/plans/ar-auth-scope-work/02-fail-closed-scope-enforcement.md`
Locked decisions: (1) unknown scope → reject whole request with `invalid_scope`;
(2) `Client.AllowedScopes` enforced as per-client allowlist; (3) code-borne scopes
re-validated at the token endpoint; (4) fail-closed from day one.

Standing verification for every task: `dotnet test backend/backend.sln` green and
`dotnet build backend/backend.sln` clean.

## Phase 1 — Foundation: single scope-policy source of truth

- [x] **T1 — Test infrastructure + validator seam** (M, no deps)
  - Add `Microsoft.EntityFrameworkCore.InMemory` to `backend.Tests`; fail-fast check that `AppDbContext` runs on InMemory (`OnModelCreating` uses Cosmos-only `ToContainer`/`HasPartitionKey`). **Done:** works — Cosmos annotations tolerated; only embedded document collections (`User.ExternalIdentities`, `Client.ClientSecrets`) needed ignoring. Shared helper: `backend.Tests/Data/TestAppDbContext.cs`; probe test: `AppDbContextInMemoryTests`. No emulator needed.
  - Create `IScopePolicy`/`ScopePolicyService` (`backend/Services/IScopePolicy.cs`, `ScopePolicyService.cs`, DI-registered in `Program.cs`) with `ValidateScopesAsync(user, client, requested[], flow)` → granted list + per-scope rejections with reasons. `flow` ∈ {UserAuthCode, Refresh, ClientCredentials}. Non-standard scopes currently fail closed (rejected, not yet evaluated) — T2–T4 fill the branches; service not wired into any issuance path yet, so no runtime behavior change.
  - Tests: standard OIDC scopes (`openid profile email offline_access`) always granted; order preserved; duplicates collapsed; empty request → empty result.
  - Files: `backend.Tests/*.csproj`, `backend/Services/IScopePolicy.cs`, `ScopePolicyService.cs` (new).

- [x] **T2 — Plain-scope policy** (S, depends T1)
  - Scope must be defined in `ApplicationScopes`, on `client.AllowedScopes`, and (user assignment | `IsAdminApproved`); `IsClientOnly` rejected in user flows.
  - Port, don't fork, the non-`api://` branch of `IsScopeAuthorizedAsync` (TokenService.cs:579–600). Deliberate divergences: legacy client-only bypass (granted) → reject in user flows; no admin bypass for plain scopes (preserved — admin bypass exists only in the cross-app branch); `ClientCredentials` flow grants only client-only allowlisted definitions.
  - TDD tests (11): assigned ✓ / admin-approved ✓ / client-only-in-user-flow ✗ (even assigned) / undefined ✗ / defined-for-other-client ✗ / not-allowlisted ✗ / unassigned ✗ / admin-user-unassigned ✗ / client-credentials client-only ✓ / client-credentials non-client-only ✗ / null user ✗.
  - Files: `ScopePolicyService.cs` (plain branches + batched loads), `backend.Tests/Services/ScopePolicyServiceTests.cs`.

- [x] **T3 — Self-referencing `api://` policy** (S, depends T1)
  - Scope exists + on `AllowedScopes` (full `api://` form) + (user `UserClientScopes` assignment | `IsAdminApproved`); `IsClientOnly` → reject in user flow. Assignment accepted in bare-name or full form (assignments store the admin-entered string verbatim). Malformed `api://` scopes rejected. ClientCredentials: client-only + allowlisted only.
  - `IsScopeAuthorizedAsync` now delegates self-referencing scopes to the policy (fixed: previously false for every self-scope). **Sequencing note:** the unconditional-grant bypass in `GenerateAccessToken` (TokenService.cs:66–76) is removed in T5 (issuance backstop), where issuance is rewired through the policy wholesale — removing it here alone would strip all self scopes until then.
  - TDD tests (16): assigned-bare ✓ / assigned-full ✓ / admin-approved ✓ / unassigned ✗ (old bypass case) / undefined ✗ / not-allowlisted ✗ / client-only ✗ / client-credentials client-only ✓ / client-credentials non-client-only ✗ / null user ✗ / malformed ×4 ✗ / `IsScopeAuthorizedAsync` delegation ✓+✗.
  - Files: `ScopePolicyService.cs` (`TryParseApiScope` + self-ref branch), `TokenService.cs` (policy injection + delegation), tests.

- [x] **T4 — Cross-app `api://` policy** (S, depends T1)
  - Requires: approved `CrossAppTrust` (Matches) + target definition exists + full `api://` form on requesting client's `AllowedScopes`. User flow then grants on assignment (bare/full) | target definition `IsClientOnly` | global admin — legacy semantics preserved, incl. **no** `IsAdminApproved` fallback on the target definition (pinned by test). ClientCredentials: trust + client-only target only. Batched trust/target-scope loads; assignments keyed by (clientId, scope) across clients.
  - `IsScopeAuthorizedAsync` now delegates **all** scope kinds to the policy (standard/plain/self/cross) — the inline duplicate is gone. Pinned change: client-only plain scopes now false (legacy bypass returned true).
  - TDD tests (17): trusted+assigned ✓ / full-form assignment ✓ / client-only target ✓ / admin user ✓ / no trust ✗ / unapproved trust ✗ / trust-for-other-name ✗ / undefined target ✗ / not-allowlisted ✗ / unassigned ✗ / target-admin-approved-unassigned ✗ / client-credentials ×2 / null user ✗ / `IsScopeAuthorizedAsync` delegation ×3.
  - Files: `ScopePolicyService.cs`, `TokenService.cs`, `backend.Tests`.

- [x] **Checkpoint 1** — after T1–T4
  - All backend.Tests green (58); build clean, 0 warnings; policy is the single source of truth and `IsScopeAuthorizedAsync` fully delegates. **Deferred to T5:** `GenerateAccessToken`'s inline validation + self-scope bypass — rewired wholesale in the issuance backstop. Ready for Phase 2 review.

## Phase 2 — Enforcement wiring

- [x] **T5 — Issuance backstop** (M, depends T2–T4)
  - `GenerateAccessToken` rewired: requested scopes + admin-approved implicit candidates (full api:// form, as legacy) → single policy call (`UserAuthCode`); only granted scopes minted, rejections logged. Legacy inline validation deleted incl. the self-scope `continue` bypass, client-only pre-filter, and duplicate cross-app checks. Role claims now reflect only the granted set (legacy added every assignment regardless of grant); audiences derive from granted api:// targets.
  - Admin-approved auto-grant preserved **through the policy**: implicit candidates mint only when defined + allowlisted + not client-only. Not-allowlisted implicit scopes no longer auto-mint (fail-closed change; T8 audit surfaces affected clients).
  - `GenerateClientAccessToken` rewired the same way (`ClientCredentials` flow). Empty-request grant-all preserved as candidate generation (own + trusted cross-app client-only, api:// form) but now policy-gated — can narrow legacy set; T8 audits.
  - Tests (14 new, RED first: 6 failing on legacy): valid verbatim, bogus self dropped, unassigned self dropped, client-only plain dropped, undefined plain dropped, admin-approved implicit ✓/✗(allowlist), cross trusted+aud ✓, cross untrusted ✗+no aud, assigned-not-requested role pin, client-token ×4 (api-form grant, non-client-only dropped, empty-request allowlist filtering, untrusted cross dropped).
  - Files: `TokenService.cs`, `backend.Tests/Services/GenerateAccessTokenTests.cs`.

- [x] **T6 — Authorize-boundary gate** (M, depends T2–T4)
  - Shared `ScopeGate` helper (`backend/Services/ScopeGate.cs`): splits scope string, runs policy; unknown client (prototype) ⇒ standard OIDC scopes only, non-standard fails closed.
  - Gate wired before `CreateAuthCodeAsync` at all five sites: `AuthorizeFunction` skip_prompt (redirect `/error?error=invalid_scope`, prototypes included), `LoginFunction`, `GoogleOAuthFunction` callback, `PasskeyFunction`, `TelegramOAuthFunction` callback (JSON `invalid_scope` otherwise). Rejecting abandons the batch (no commit) = fail closed. Added `IUserService`/`IScopePolicy`/`IClientService` injections where missing.
  - Tests (15 new): `ScopeGate` ×5 (known valid/bogus, unknown-client standard/non-standard, empty) + `AuthorizeFunction` skip_prompt ×5 with fakes (valid→code, bogus→invalid_scope+no code, unassigned→invalid_scope, prototype standard→code, prototype non-standard→invalid_scope). Endpoint tests added for Passkey (fake IPasswordlessClient) and Telegram callback (fake HTTP handler + test-RSA relay JWT) plus AuthorizeFunction; shared fakes in `backend.Tests/Fakes/`. Remaining gap: LoginFunction/GoogleOAuthFunction endpoint tests are blocked by static `GoogleJsonWebSignature.ValidateAsync` (needs Google-signed tokens) — would require a prod-code seam; deferred.
  - Files: 5 endpoint files, `ScopeGate.cs`, `ScopePolicyService.cs` (`IsStandardOidcScope`), tests.

- [x] **T7 — Token-endpoint re-validation** (S, depends T5)
  - Removed `authorizedByCode.Contains(s)` / `authorizedByToken.Contains(s)` short-circuits (TokenFunction.cs code + refresh grants); requested scopes must pass `IsScopeAuthorizedAsync` (policy-backed). No-scope-param path unchanged: code/stored scopes flow to minting where T5 filters — revoked scopes drop from access/ID tokens at next refresh instead of failing the request.

- [x] **Checkpoint 2** — after T5–T7
  - Full suite green (93 tests); build clean. Proven: bogus scope in an auth code cannot mint a token (TokenFunctionTests code-exchange case + GenerateAccessTokenTests drop cases); revoked scope requested at refresh → `invalid_scope`; Trilium-shaped request (`openid profile email api://trillium/user`, assigned/admin-approved + allowlisted) passes end-to-end at gate, endpoint, and minting layers.

## Phase 3 — Data, UI, deploy

- [x] **T8 — Pre-flight data audit** (S, no deps)
  - `scripts/scope_audit.py` (read-only; same Cosmos env conventions as `token_audit.py`): A. AllowedScopes → undefined/malformed/no-trust; B. in-use scopes on AuthCodes + live Tokens that fail user-flow policy (grouped, tombstones excluded); C. admin-approved definitions not allowlisted (auto-mint loss); D. client-only definitions not allowlisted (client-credentials narrowing); E. PAT scopes undefined / not AllowPat. Exit 1 on findings (deploy gate).
  - Tests: `scripts/test_scope_audit.py` (offline fixture incl. clean case). **Live run done** against prod (`cosmos-finance-sea`, 2026-12-19; full output in `reports/scope-preflight-audit.txt`): Initial run: A=4, B=25, C=3, D=11, E=0. **Decision revised (option B):** cross-app scopes exempt from the allowlist check — approved trust is the opt-in (policy + audit updated, tests amended). **Decision revised again (full simplification):** AllowedScopes no longer enforced anywhere — plain/self defined-on-requesting-client is the opt-in (same rationale as cross-app trust). Policy, audit classifier, tests, and plan docs updated; audit sections A/C/D (allowlist-based) removed. Latest re-run (2026-12-19, `reports/scope-preflight-audit.txt`): in-use=10 (undefined: `User.Read`, `api://network-gatekeeper/admin`, backslash cron scope; unassigned: ar-auth-management admin/manage, ar-loans-api admin/guarantor, kuryente-api admin/user, stream-app/stream), PATs=0. Blocks T10 until resolved in admin UI.
  - Files: `scripts/scope_audit.py`, `scripts/test_scope_audit.py` (new).
  - Output is the admin-UI fix list; must be resolved before deploy (fail-closed day one).
  - Files: `scripts/` (new).

- [ ] **T9 — Frontend consent audit** (S, no deps — parallel)
  - Verify `frontend/src` consent screen only offers/requests policy-passing scopes; flag mismatches.
  - Files: frontend review only.

- [ ] **T10 — Deploy + smoke** (S, depends T5–T8)
  - Trilium login ✓, Immich login ✓, bogus scope in authorize URL → `invalid_scope` ✓, valid API-scope request → `scope` claim on access and ID tokens ✓.
  - Files: none (runtime verification).

## Notes

- Highest-risk unknown is T1's InMemory-provider question — deliberately first.
- T8/T9 are independent of the code tasks and can run in parallel sessions.

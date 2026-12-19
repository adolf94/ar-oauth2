# ar-auth Scope Work — Plans

Two independent changes, tracked separately. Ship in the order below.

| # | Plan | Scope | Risk |
|---|------|-------|------|
| 1 | [01-id-token-scope-claim.md](01-id-token-scope-claim.md) | ~10 lines. Emit granted scopes on the ID token (observability). | Low, additive |
| 2 | [02-fail-closed-scope-enforcement.md](02-fail-closed-scope-enforcement.md) | Fail-closed scope validation at authorize + token issuance. Behavior change with data pre-flight. | Medium |

## Why two plans

- Plan 1 is purely additive: it mirrors what is *already* granted onto the access token onto the ID token. No policy change. Clients that ignore unknown claims are unaffected.
- Plan 2 changes what gets granted. It closes two gaps found during review:
  1. **Self-referencing scope bypass** — `GenerateAccessToken` (`backend/Services/TokenService.cs:66–76`) grants `api://<self>/<anything>` unconditionally, with no existence check, no trust lookup, and no per-user assignment check.
  2. **Verbatim scope propagation** — all five auth-code creation paths write `request.scope` into the code with zero validation (`AuthorizeFunction`, `LoginFunction`, `GoogleOAuthFunction`, `PasskeyFunction`, `TelegramOAuthFunction`), and the token endpoint trusts code-borne scopes wholesale (`authorizedByCode.Contains(s)` short-circuit, `TokenFunction.cs:230/311`).

## Decisions locked for Plan 2

1. Unknown/undefined scope → reject the whole request with `error=invalid_scope` (RFC 6749). No silent filtering.
2. `Client.AllowedScopes` is **not** enforced. **Revised twice at T8 pre-flight:** first cross-app exempted (approved `CrossAppTrust` is the opt-in), then plain/self too (a definition on the requesting client is the opt-in). Prod allowlists were never maintained beyond standard OIDC scopes; enforcement is definition + trust + assignment rules. The field remains in the schema/UI but is vestigial.
3. Code-borne scopes are re-validated at the token endpoint (no trust-anchor shortcut). Makes revocation effective at next refresh.
4. Fail-closed from day one — no warn-only rollout period.

## Sequencing

Ship Plan 1 first. It is independent and purely additive; after Plan 2's token backstop lands, the ID-token `scope` claim automatically reflects the tightened policy.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using backend.Models;

namespace backend.Services
{
    /// <summary>Which issuance path a scope validation belongs to.</summary>
    public enum ScopeFlow
    {
        /// <summary>Scopes requested at authorize time, before an auth code is minted.</summary>
        UserAuthCode,
        /// <summary>Scopes re-validated when exchanging a refresh token.</summary>
        Refresh,
        /// <summary>Machine-to-machine client_credentials grant (no user).</summary>
        ClientCredentials
    }

    /// <summary>A single requested scope that the policy would not grant, and why.</summary>
    public sealed record ScopeRejection(string Scope, string Reason);

    /// <summary>
    /// Outcome of validating a requested scope set: the scopes that may be
    /// granted, and those rejected (with reasons). Callers decide whether a
    /// rejection is fatal (authorize: reject whole request, RFC 6749
    /// invalid_scope) or a filter (issuance backstop: drop + log).
    /// </summary>
    public sealed record ScopeValidationResult(
        IReadOnlyList<string> Granted,
        IReadOnlyList<ScopeRejection> Rejected);

    /// <summary>
    /// Single source of truth for scope-grant policy. Replaces the divergent
    /// inline checks that previously lived in TokenService.GenerateAccessToken
    /// and TokenService.IsScopeAuthorizedAsync (see
    /// docs/plans/ar-auth-scope-work/02-fail-closed-scope-enforcement.md).
    /// </summary>
    public interface IScopePolicy
    {
        Task<ScopeValidationResult> ValidateScopesAsync(
            User? user,
            Client client,
            IEnumerable<string> requestedScopes,
            ScopeFlow flow,
            CancellationToken cancellationToken = default);
    }
}

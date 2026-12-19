using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using backend.Models;

namespace backend.Services
{
    /// <summary>
    /// Shared authorize-boundary gate (Plan 2, T6): splits the raw scope
    /// string every login endpoint receives and runs it through the scope
    /// policy BEFORE an auth code is minted. Callers format the rejection
    /// in their own idiom (redirect to /error, or invalid_scope JSON).
    /// </summary>
    public static class ScopeGate
    {
        public static string[] Split(string? scope) =>
            string.IsNullOrWhiteSpace(scope)
                ? []
                : scope.Split(' ', System.StringSplitOptions.RemoveEmptyEntries);

        /// <summary>
        /// Validates requested scopes for a user-initiated flow. An unknown
        /// client (null — e.g. prototype mode) cannot be policy-checked, so
        /// only standard OIDC scopes pass; anything else fails closed.
        /// </summary>
        public static async Task<ScopeValidationResult> ValidateUserScopesAsync(
            IScopePolicy policy,
            User user,
            Client? client,
            string? scope)
        {
            var requested = Split(scope);

            if (client == null)
            {
                var granted = requested.Where(ScopePolicyService.IsStandardOidcScope).ToList();
                var rejected = requested
                    .Where(s => !ScopePolicyService.IsStandardOidcScope(s))
                    .Select(s => new ScopeRejection(s, "scope cannot be validated for an unknown client"))
                    .ToList();
                return new ScopeValidationResult(granted, rejected);
            }

            return await policy.ValidateScopesAsync(user, client, requested, ScopeFlow.UserAuthCode);
        }

        /// <summary>Human-readable "scope: reason; scope: reason" summary for error responses.</summary>
        public static string DescribeRejections(ScopeValidationResult result) =>
            string.Join("; ", result.Rejected.Select(r => $"{r.Scope}: {r.Reason}"));

        public static bool HasRejections(ScopeValidationResult result) => result.Rejected.Count > 0;
    }
}

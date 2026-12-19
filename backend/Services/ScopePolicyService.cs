using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using backend.Data;
using backend.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace backend.Services
{
    public class ScopePolicyService : IScopePolicy
    {
        // Standard OIDC scopes: always granted, no DB lookup (matches the
        // fast path in TokenService.IsScopeAuthorizedAsync).
        private static readonly HashSet<string> StandardOidcScopes = new()
        {
            "openid", "profile", "email", "offline_access"
        };

        /// <summary>True for the standard OIDC scopes the policy always grants.</summary>
        public static bool IsStandardOidcScope(string scope) => StandardOidcScopes.Contains(scope);

        private readonly AppDbContext _dbContext;
        private readonly ILogger<ScopePolicyService> _logger;

        public ScopePolicyService(AppDbContext dbContext, ILogger<ScopePolicyService> logger)
        {
            _dbContext = dbContext;
            _logger = logger;
        }

        public async Task<ScopeValidationResult> ValidateScopesAsync(
            User? user,
            Client client,
            IEnumerable<string> requestedScopes,
            ScopeFlow flow,
            CancellationToken cancellationToken = default)
        {
            var requested = (requestedScopes ?? [])
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .Distinct()
                .ToList();

            var granted = new List<string>();
            var rejected = new List<ScopeRejection>();

            // Batch loads (one query per set, never per scope).
            var clientScopes = await _dbContext.ApplicationScopes
                .Where(s => s.ClientId == client.ClientId)
                .ToListAsync(cancellationToken);

            // Assignments keyed "clientId␟scope" across all clients — plain and
            // self-referencing scopes key on the requesting client; cross-app
            // scopes key on the target client.
            var userAssignments = user == null
                ? new HashSet<string>()
                : (await _dbContext.UserClientScopes
                    .Where(u => u.UserId == user.Id)
                    .Select(u => new { u.ClientId, u.Scope })
                    .ToListAsync(cancellationToken))
                  .Select(u => AssignmentKey(u.ClientId, u.Scope))
                  .ToHashSet();

            // Cross-app batch loads, only when such scopes were requested.
            var crossTargets = requested
                .Where(s => s.StartsWith("api://") &&
                            TryParseApiScope(s, out var target, out _) &&
                            target != client.ClientId)
                .Select(s => { TryParseApiScope(s, out var target, out _); return target; })
                .Distinct()
                .ToList();
            var trusts = crossTargets.Count == 0
                ? new List<CrossAppTrust>()
                : await _dbContext.CrossAppTrusts
                    .Where(t => t.RequestingClientId == client.ClientId && t.IsApproved)
                    .ToListAsync(cancellationToken);
            var targetScopes = crossTargets.Count == 0
                ? new List<ApplicationScope>()
                : await _dbContext.ApplicationScopes
                    .Where(s => crossTargets.Contains(s.ClientId))
                    .ToListAsync(cancellationToken);

            foreach (var scope in requested)
            {
                if (StandardOidcScopes.Contains(scope))
                {
                    granted.Add(scope);
                }
                else if (scope.StartsWith("api://"))
                {
                    EvaluateApiScope(scope, user, client, flow, clientScopes, targetScopes, trusts, userAssignments, granted, rejected);
                }
                else if (flow == ScopeFlow.ClientCredentials)
                {
                    EvaluatePlainScopeClientCredentials(scope, client, clientScopes, granted, rejected);
                }
                else if (user == null)
                {
                    rejected.Add(new ScopeRejection(scope, "user flow requires a user"));
                }
                else
                {
                    EvaluatePlainScopeUserFlow(scope, client, clientScopes, userAssignments, granted, rejected);
                }
            }

            return new ScopeValidationResult(granted, rejected);
        }

        /// <summary>
        /// Parses "api://&lt;targetClientId&gt;/&lt;name&gt;". Both parts must be
        /// non-empty; the name may itself contain '/'. Shared with callers
        /// that need the same split (TokenService self-reference delegation).
        /// </summary>
        public static bool TryParseApiScope(string scope, out string targetClientId, out string name)
        {
            targetClientId = string.Empty;
            name = string.Empty;

            if (!scope.StartsWith("api://"))
                return false;

            var rest = scope.Substring("api://".Length);
            var separator = rest.IndexOf('/');
            if (separator <= 0 || separator == rest.Length - 1)
                return false;

            targetClientId = rest.Substring(0, separator);
            name = rest.Substring(separator + 1);
            return true;
        }

        private static string AssignmentKey(string clientId, string scope) => $"{clientId}\u001f{scope}";

        private void EvaluateApiScope(
            string scope,
            User? user,
            Client client,
            ScopeFlow flow,
            List<ApplicationScope> clientScopes,
            List<ApplicationScope> targetScopes,
            List<CrossAppTrust> trusts,
            HashSet<string> userAssignments,
            List<string> granted,
            List<ScopeRejection> rejected)
        {
            if (!TryParseApiScope(scope, out var targetClientId, out var name))
            {
                rejected.Add(new ScopeRejection(scope, "malformed api:// scope"));
                return;
            }

            if (targetClientId != client.ClientId)
            {
                EvaluateCrossAppApiScope(scope, targetClientId, name, user, client, flow, targetScopes, trusts, userAssignments, granted, rejected);
                return;
            }

            EvaluateSelfReferencingApiScope(scope, name, user, client, flow, clientScopes, userAssignments, granted, rejected);
        }

        /// <summary>
        /// Cross-app api:// scopes (T4) — ported from the trust/assignment
        /// checks in TokenService.GenerateAccessToken and
        /// IsScopeAuthorizedAsync, plus Plan 2 hardening: the target
        /// definition must exist. The full api:// form is NOT required on the
        /// requesting client's AllowedScopes (decision revised at T8
        /// pre-flight): an approved trust for this exact scope is the
        /// opt-in. Legacy semantics preserved:
        /// a client-only target definition grants in user flows; global
        /// admins bypass assignment; there is no IsAdminApproved fallback
        /// on the target definition (unlike plain/self scopes).
        /// </summary>
        private static void EvaluateCrossAppApiScope(
            string scope,
            string targetClientId,
            string name,
            User? user,
            Client client,
            ScopeFlow flow,
            List<ApplicationScope> targetScopes,
            List<CrossAppTrust> trusts,
            HashSet<string> userAssignments,
            List<string> granted,
            List<ScopeRejection> rejected)
        {
            if (flow != ScopeFlow.ClientCredentials && user == null)
            {
                rejected.Add(new ScopeRejection(scope, "user flow requires a user"));
                return;
            }

            if (!trusts.Any(t => t.Matches(scope)))
            {
                rejected.Add(new ScopeRejection(scope, "no approved trust for this scope"));
                return;
            }

            var definition = targetScopes.FirstOrDefault(s => s.ClientId == targetClientId && s.Name == name);
            if (definition == null)
            {
                rejected.Add(new ScopeRejection(scope, "undefined scope"));
                return;
            }

            // No AllowedScopes check for cross-app scopes (decision revised at
            // T8 pre-flight): an approved CrossAppTrust for this exact scope
            // is the requesting client's opt-in, superseding allowlist
            // duplication. Plain/self scopes remain allowlist-gated.
            if (flow == ScopeFlow.ClientCredentials)
            {
                if (definition.IsClientOnly != true)
                {
                    rejected.Add(new ScopeRejection(scope, "scope is not a client-only scope"));
                    return;
                }

                granted.Add(scope);
                return;
            }

            var isAssigned = userAssignments.Contains(AssignmentKey(targetClientId, name)) ||
                             userAssignments.Contains(AssignmentKey(targetClientId, scope));
            if (isAssigned || definition.IsClientOnly == true || user!.Roles.Contains("admin"))
            {
                granted.Add(scope);
                return;
            }

            rejected.Add(new ScopeRejection(scope, "user is not assigned this scope"));
        }

        /// <summary>
        /// Self-referencing api:// scopes (T3): the target is the requesting
        /// client itself. Same gates as plain scopes — definition must exist
        /// for this client, the full api:// form must be on AllowedScopes,
        /// then user assignment (bare name or full form; assignments store
        /// the admin-entered string verbatim) or IsAdminApproved. Replaces
        /// the legacy unconditional grant in GenerateAccessToken.
        /// </summary>
        private static void EvaluateSelfReferencingApiScope(
            string scope,
            string name,
            User? user,
            Client client,
            ScopeFlow flow,
            List<ApplicationScope> clientScopes,
            HashSet<string> userAssignments,
            List<string> granted,
            List<ScopeRejection> rejected)
        {
            if (flow != ScopeFlow.ClientCredentials && user == null)
            {
                rejected.Add(new ScopeRejection(scope, "user flow requires a user"));
                return;
            }

            var definition = clientScopes.FirstOrDefault(s => s.Name == name);
            if (definition == null)
            {
                rejected.Add(new ScopeRejection(scope, "undefined scope"));
                return;
            }

            if (!client.AllowedScopes.Contains(scope))
            {
                rejected.Add(new ScopeRejection(scope, "scope is not in the client's AllowedScopes"));
                return;
            }

            if (flow == ScopeFlow.ClientCredentials)
            {
                if (definition.IsClientOnly != true)
                {
                    rejected.Add(new ScopeRejection(scope, "scope is not a client-only scope"));
                    return;
                }

                granted.Add(scope);
                return;
            }

            if (definition.IsClientOnly == true)
            {
                rejected.Add(new ScopeRejection(scope, "client-only scope cannot be granted in a user flow"));
                return;
            }

            if (userAssignments.Contains(AssignmentKey(client.ClientId, name)) ||
                userAssignments.Contains(AssignmentKey(client.ClientId, scope)) ||
                definition.IsAdminApproved)
            {
                granted.Add(scope);
                return;
            }

            rejected.Add(new ScopeRejection(scope, "user is not assigned this scope"));
        }

        /// <summary>
        /// Plain scopes in user flows (T2) — ported from the non-api:// branch
        /// of TokenService.IsScopeAuthorizedAsync, with two deliberate changes
        /// from Plan 2: the scope must exist in ApplicationScopes and be on the
        /// client's AllowedScopes, and client-only scopes are rejected (the
        /// legacy branch granted them via a bypass; user sessions strip them
        /// at issuance anyway, so rejecting is the honest signal).
        /// </summary>
        private static void EvaluatePlainScopeUserFlow(
            string scope,
            Client client,
            List<ApplicationScope> clientScopes,
            HashSet<string> userAssignments,
            List<string> granted,
            List<ScopeRejection> rejected)
        {
            var definition = clientScopes.FirstOrDefault(s => s.Name == scope);
            if (definition == null)
            {
                rejected.Add(new ScopeRejection(scope, "undefined scope"));
                return;
            }

            if (!client.AllowedScopes.Contains(scope))
            {
                rejected.Add(new ScopeRejection(scope, "scope is not in the client's AllowedScopes"));
                return;
            }

            if (definition.IsClientOnly == true)
            {
                rejected.Add(new ScopeRejection(scope, "client-only scope cannot be granted in a user flow"));
                return;
            }

            if (userAssignments.Contains(AssignmentKey(client.ClientId, scope)) || definition.IsAdminApproved)
            {
                granted.Add(scope);
                return;
            }

            rejected.Add(new ScopeRejection(scope, "user is not assigned this scope"));
        }

        /// <summary>
        /// Plain scopes for client_credentials: only client-only definitions
        /// on the client's allowlist are grantable (mirrors the grantable set
        /// GenerateClientAccessToken computes today).
        /// </summary>
        private static void EvaluatePlainScopeClientCredentials(
            string scope,
            Client client,
            List<ApplicationScope> clientScopes,
            List<string> granted,
            List<ScopeRejection> rejected)
        {
            var definition = clientScopes.FirstOrDefault(s => s.Name == scope);
            if (definition == null)
            {
                rejected.Add(new ScopeRejection(scope, "undefined scope"));
                return;
            }

            if (!client.AllowedScopes.Contains(scope))
            {
                rejected.Add(new ScopeRejection(scope, "scope is not in the client's AllowedScopes"));
                return;
            }

            if (definition.IsClientOnly != true)
            {
                rejected.Add(new ScopeRejection(scope, "scope is not a client-only scope"));
                return;
            }

            granted.Add(scope);
        }
    }
}

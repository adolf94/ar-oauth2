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

            // Batch loads (one query per set, never per scope). Definitions and
            // assignments only concern the requesting client for plain scopes;
            // api:// branches (T3/T4) will load trusts/target sets here too.
            var clientScopes = await _dbContext.ApplicationScopes
                .Where(s => s.ClientId == client.ClientId)
                .ToListAsync(cancellationToken);
            var userAssignments = user == null
                ? new HashSet<string>()
                : (await _dbContext.UserClientScopes
                    .Where(u => u.UserId == user.Id && u.ClientId == client.ClientId)
                    .Select(u => u.Scope)
                    .ToListAsync(cancellationToken))
                  .ToHashSet();

            foreach (var scope in requested)
            {
                if (StandardOidcScopes.Contains(scope))
                {
                    granted.Add(scope);
                }
                else if (scope.StartsWith("api://"))
                {
                    // T3 (self-referencing) / T4 (cross-app) fill these in.
                    // Until then the policy fails closed. This service is not
                    // wired into any issuance path yet, so no runtime change.
                    rejected.Add(new ScopeRejection(scope, "Non-standard scope not yet evaluated by scope policy"));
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

            if (userAssignments.Contains(scope) || definition.IsAdminApproved)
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

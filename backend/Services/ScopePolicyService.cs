using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using backend.Data;
using backend.Models;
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

        public Task<ScopeValidationResult> ValidateScopesAsync(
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

            foreach (var scope in requested)
            {
                if (StandardOidcScopes.Contains(scope))
                {
                    granted.Add(scope);
                }
                else
                {
                    // T2–T4 fill in the non-standard branches (plain,
                    // self-referencing api://, cross-app api://). Until then
                    // the policy fails closed: not granted here. This service
                    // is not wired into any issuance path yet, so this does
                    // not change runtime behavior.
                    rejected.Add(new ScopeRejection(scope, "Non-standard scope not yet evaluated by scope policy"));
                }
            }

            return Task.FromResult(new ScopeValidationResult(granted, rejected));
        }
    }
}

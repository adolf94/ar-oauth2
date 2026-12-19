using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using backend.DTOs;
using backend.Models;
using backend.Services;
using System.Linq;

namespace backend.Endpoints
{
    public class AuthorizeFunction
    {
        private readonly ILogger<AuthorizeFunction> _logger;
        private readonly IClientService _clientService;
        private readonly IAuthCodeService _authCodeService;
        private readonly ITokenService _tokenService;
        private readonly IUserService _userService;
        private readonly IScopePolicy _scopePolicy;

        public AuthorizeFunction(
            ILogger<AuthorizeFunction> logger, 
            IClientService clientService,
            IAuthCodeService authCodeService,
            ITokenService tokenService,
            IUserService userService,
            IScopePolicy scopePolicy)
        {
            _logger = logger;
            _clientService = clientService;
            _authCodeService = authCodeService;
            _tokenService = tokenService;
            _userService = userService;
            _scopePolicy = scopePolicy;
        }

        [Function("Authorize")]
        public async Task<IActionResult> Run(
            [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "api/authorize")] HttpRequest req)
        {
            _logger.LogInformation("Authorization endpoint invoked.");

            var request = new AuthorizeRequest
            {
                client_id             = (string?)req.Query["client_id"]             ?? string.Empty,
                redirect_uri          = (string?)req.Query["redirect_uri"]          ?? string.Empty,
                response_type         = (string?)req.Query["response_type"]         ?? string.Empty,
                state                 = (string?)req.Query["state"]                 ?? string.Empty,
                code_challenge        = (string?)req.Query["code_challenge"]        ?? string.Empty,
                code_challenge_method = (string?)req.Query["code_challenge_method"] ?? string.Empty,
                nonce                 = (string?)req.Query["nonce"]                 ?? string.Empty,
                scope                 = (string?)req.Query["scope"]                 ?? string.Empty,
                link_token            = (string?)req.Query["link_token"]
            };

            // 1. Validate required parameters
            if (string.IsNullOrEmpty(request.client_id) || request.response_type != "code")
                return RedirectToError("invalid_request", "client_id and response_type=code are required.");

            var isPrototype = (string?)req.Query["prototype"] == "true";

            // 2. Validate client_id and redirect_uri against the DB (Skip for prototypes)
            Client? client = null;
            if (!isPrototype)
            {
                client = await _clientService.GetByClientIdAsync(request.client_id);
                if (client == null)
                    return RedirectToError("unauthorized_client", "Unknown client_id.");

                if (!string.IsNullOrEmpty(request.redirect_uri) &&
                    !client.RedirectUris.Contains(request.redirect_uri))
                    return RedirectToError("invalid_request", "redirect_uri is not registered for this client.");

                // 3. Enforce PKCE for public clients
                if ((client.ClientSecrets == null || !client.ClientSecrets.Any()) && string.IsNullOrEmpty(request.code_challenge))
                    return RedirectToError("invalid_request", "PKCE (code_challenge) is required for public clients.");
            }

            // 4. Check for existing session (Auto-Login)
            // We only bypass the login page if explicitly requested via skip_prompt=true
            // Otherwise, we let the SPA show the "Active Session" UI first.
            var skipPrompt = (string?)req.Query["skip_prompt"] == "true";
            if (skipPrompt)
            {
                var sessionUserId = AuthHelper.GetSessionUserId(req, _tokenService);
                if (!string.IsNullOrEmpty(sessionUserId))
                {
                    _logger.LogInformation("Bypassing login via skip_prompt=true for user {UserId}.", sessionUserId);

                    // Scope gate (T6): validate before minting the auth code.
                    // Partial grant: proceed with the granted subset when at
                    // least one requested api:// scope passes; reject whole
                    // only when api scopes were requested and none passed.
                    // Prototypes may not have loaded the client above; resolve
                    // it here (null ⇒ unknown client ⇒ standard scopes only).
                    var sessionUser = await _userService.GetByIdAsync(sessionUserId);
                    string? grantedScopes = null;
                    if (sessionUser != null)
                    {
                        client ??= await _clientService.GetByClientIdAsync(request.client_id);
                        var requested = ScopeGate.Split(request.scope);
                        var gate = await ScopeGate.ValidateUserScopesAsync(_scopePolicy, sessionUser, client, request.scope);
                        if (ScopeGate.ShouldRejectRequest(requested, gate))
                        {
                            _logger.LogWarning("Authorize rejected scope(s) for client {ClientId}, user {UserId}: {Rejections}",
                                request.client_id, sessionUserId, ScopeGate.DescribeRejections(gate));
                            return RedirectToError("invalid_scope", $"Requested scope is not authorized: {ScopeGate.DescribeRejections(gate)}");
                        }
                        if (ScopeGate.HasRejections(gate))
                        {
                            _logger.LogWarning("Authorize partially granted scopes for client {ClientId}, user {UserId}; dropped: {Rejections}",
                                request.client_id, sessionUserId, ScopeGate.DescribeRejections(gate));
                        }
                        grantedScopes = ScopeGate.GrantedScopesString(gate);
                    }
                    
                    var authCode = await _authCodeService.CreateAuthCodeAsync(
                        request.client_id,
                        sessionUserId,
                        request.redirect_uri,
                        request.code_challenge,
                        request.code_challenge_method,
                        grantedScopes ?? request.scope,
                        request.nonce
                    );

                    var successUrl = request.redirect_uri;
                    successUrl += (successUrl.Contains("?") ? "&" : "?") + $"code={System.Uri.EscapeDataString(authCode.Id)}";
                    if (!string.IsNullOrEmpty(request.state))
                        successUrl += $"&state={System.Uri.EscapeDataString(request.state)}";

                    return new RedirectResult(successUrl);
                }
            }

            var loginUrl = $"/login" +
                           $"?client_id={Uri.EscapeDataString(request.client_id)}" +
                           $"&response_type={Uri.EscapeDataString(request.response_type)}" +
                           $"&redirect_uri={Uri.EscapeDataString(request.redirect_uri)}" +
                           $"&state={Uri.EscapeDataString(request.state)}" +
                           $"&code_challenge={Uri.EscapeDataString(request.code_challenge)}" +
                           $"&code_challenge_method={Uri.EscapeDataString(request.code_challenge_method)}" +
                           $"&nonce={Uri.EscapeDataString(request.nonce)}" +
                           $"&scope={Uri.EscapeDataString(request.scope)}" +
                           (string.IsNullOrEmpty(request.link_token) ? "" : $"&link_token={Uri.EscapeDataString(request.link_token)}") +
                           (isPrototype ? "&prototype=true" : "");

            return new RedirectResult(loginUrl);
        }

        private static RedirectResult RedirectToError(string error, string description) =>
            new RedirectResult($"/error?error={Uri.EscapeDataString(error)}&error_description={Uri.EscapeDataString(description)}");
    }
}

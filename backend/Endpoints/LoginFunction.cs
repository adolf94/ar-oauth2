using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using backend.Services;
using System.Text.Json;
using System.IO;
using Google.Apis.Auth;

namespace backend.Endpoints
{
    public class LoginRequest
    {
        public string google_id_token { get; set; } = string.Empty;
        
        // For testing only: email lookup with no password.
        public string client_id { get; set; } = string.Empty;
        public string response_type { get; set; } = "code";
        public string redirect_uri { get; set; } = string.Empty;
        public string code_challenge { get; set; } = string.Empty;
        public string code_challenge_method { get; set; } = string.Empty;
        public string nonce { get; set; } = string.Empty;
        public string scope { get; set; } = string.Empty;
        public string state { get; set; } = string.Empty;
    }

    public class LoginFunction
    {
        private readonly ILogger<LoginFunction> _logger;
        private readonly IAuthCodeService _authCodeService;
        private readonly IUserService _userService;
        private readonly ITokenService _tokenService;
        private readonly IDbHelper _dbHelper;
        private readonly IClientService _clientService;
        private readonly IScopePolicy _scopePolicy;

        public LoginFunction(ILogger<LoginFunction> logger, IAuthCodeService authCodeService, IUserService userService, ITokenService tokenService, IDbHelper dbHelper, IClientService clientService, IScopePolicy scopePolicy)
        {
            _logger = logger;
            _authCodeService = authCodeService;
            _userService = userService;
            _tokenService = tokenService;
            _dbHelper = dbHelper;
            _clientService = clientService;
            _scopePolicy = scopePolicy;
        }

        [Function("Login")]
        public async Task<IActionResult> Run([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "api/login")] HttpRequest req)
        {
            _logger.LogInformation("Login endpoint invoked.");

            var requestBody = await new StreamReader(req.Body).ReadToEndAsync();
            var loginReq = JsonSerializer.Deserialize<LoginRequest>(requestBody, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

            if (loginReq == null)
                return new BadRequestObjectResult(new { error = "invalid_request", error_description = "Invalid payload." });

            string targetEmail = string.Empty;

            // 1. Google Login Flow
            if (!string.IsNullOrEmpty(loginReq.google_id_token))
            {
                try
                {
                    var googleClientId = Environment.GetEnvironmentVariable("GoogleClientId");
                    if (string.IsNullOrEmpty(googleClientId))
                    {
                        _logger.LogError("GoogleClientId is not set in environment.");
                        return new StatusCodeResult(500);
                    }

                    var payload = await GoogleJsonWebSignature.ValidateAsync(loginReq.google_id_token, new GoogleJsonWebSignature.ValidationSettings
                    {
                        Audience = new[] { googleClientId }
                    });

                    targetEmail = payload.Email;
                    var googleName = payload.Name;
                    var googlePicture = payload.Picture;
                    _logger.LogInformation("Successfully validated Google ID token for {Email}", targetEmail);

                    _dbHelper.BeginBatch();

                    var user = await _userService.GetByEmailAsync(targetEmail);
                    if (user == null)
                    {
                        _logger.LogInformation("User {Email} not found — creating user from Google provisioning.", targetEmail);
                        user = await _userService.CreateUserAsync(targetEmail, null, new System.Collections.Generic.List<string> { "user" }, "google", payload.Subject, googleName, payload.Subject, targetEmail, null, googlePicture);
                    }
                    
                    // Sync details from Google on every login (Name, Picture, etc.)
                    user.SyncIdentity("google", payload.Subject, payload.Subject, googleName, targetEmail, null, googlePicture);

                    // Scope gate (T6): validate before minting the auth code.
                    // Partial grant: proceed with the granted subset when at
                    // least one requested api:// scope passes. Rejecting here
                    // abandons the batch (no commit), discarding any deferred
                    // provisioning — fail closed.
                    var loginClient = await _clientService.GetByClientIdAsync(loginReq.client_id);
                    var requestedLoginScopes = ScopeGate.Split(loginReq.scope);
                    var gate = await ScopeGate.ValidateUserScopesAsync(_scopePolicy, user, loginClient, loginReq.scope);
                    if (ScopeGate.ShouldRejectRequest(requestedLoginScopes, gate))
                    {
                        _logger.LogWarning("Login rejected scope(s) for client {ClientId}, user {UserId}: {Rejections}",
                            loginReq.client_id, user.Id, ScopeGate.DescribeRejections(gate));
                        return new BadRequestObjectResult(new { error = "invalid_scope", error_description = $"Requested scope is not authorized: {ScopeGate.DescribeRejections(gate)}" });
                    }
                    if (ScopeGate.HasRejections(gate))
                    {
                        _logger.LogWarning("Login partially granted scopes for client {ClientId}, user {UserId}; dropped: {Rejections}",
                            loginReq.client_id, user.Id, ScopeGate.DescribeRejections(gate));
                    }
                    var grantedLoginScopes = ScopeGate.GrantedScopesString(gate);
                    
                    // Generate authorization code
                    var authCode = await _authCodeService.CreateAuthCodeAsync(
                        loginReq.client_id,
                        user.Id,
                        loginReq.redirect_uri,
                        loginReq.code_challenge,
                        loginReq.code_challenge_method,
                        grantedLoginScopes,
                        loginReq.nonce
                    );

                    await _dbHelper.CommitBatchAsync();
                    
                    // Set active session cookie (HttpOnly/Secure)
                    var sessionToken = _tokenService.GenerateSessionToken(user);
                    AuthHelper.SetSessionCookie(req.HttpContext.Response, sessionToken);

                    // Return code + state so the SPA can redirect to the redirect_uri
                    return new OkObjectResult(new { code = authCode.Id, state = loginReq.state });
                }
                catch (InvalidJwtException ex)
                {
                    _logger.LogWarning(ex, "Invalid Google ID token.");
                    return new UnauthorizedObjectResult(new { error = "invalid_token", error_description = "Invalid Google ID token." });
                }
            }
            else
            {
                return new BadRequestObjectResult(new { error = "invalid_request", error_description = "google_id_token is required." });
            }
        }
    }
}

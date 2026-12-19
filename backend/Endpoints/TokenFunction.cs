using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using backend.DTOs;
using backend.Services;
using System.Text.Json;
using System.IO;
using System;
using System.Linq;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using backend.Data;
using Microsoft.EntityFrameworkCore;

namespace backend.Endpoints
{
    public class TokenFunction
    {
        private readonly ILogger<TokenFunction> _logger;
        private readonly IAuthCodeService _authCodeService;
        private readonly ITokenService _tokenService;
        private readonly IUserService _userService;
        private readonly IClientService _clientService;
        private readonly AppDbContext _dbContext;

        public TokenFunction(
            ILogger<TokenFunction> logger,
            IAuthCodeService authCodeService,
            ITokenService tokenService,
            IUserService userService,
            IClientService clientService,
            AppDbContext dbContext)
        {
            _logger = logger;
            _authCodeService = authCodeService;
            _tokenService = tokenService;
            _userService = userService;
            _clientService = clientService;
            _dbContext = dbContext;
        }

        [Function("Token")]
        public async Task<IActionResult> Run([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "api/token")] HttpRequest req)
        {
            _logger.LogInformation("Token endpoint invoked.");

            // Support both JSON and application/x-www-form-urlencoded bodies
            TokenRequest? tokenReq = null;

            var contentType = req.ContentType ?? string.Empty;
            if (contentType.Contains("application/x-www-form-urlencoded"))
            {
                var form = await req.ReadFormAsync();
                tokenReq = new TokenRequest
                {
                    grant_type    = form["grant_type"].ToString()    ?? string.Empty,
                    code          = form["code"].ToString()          ?? string.Empty,
                    client_id     = form["client_id"].ToString()     ?? string.Empty,
                    client_secret = form["client_secret"].ToString() ?? string.Empty,
                    redirect_uri  = form["redirect_uri"].ToString()  ?? string.Empty,
                    code_verifier = form["code_verifier"].ToString() ?? string.Empty,
                    refresh_token = form["refresh_token"].ToString() ?? string.Empty,
                    scope         = form["scope"].ToString()         ?? string.Empty,
                    token         = form["token"].ToString()         ?? string.Empty
                };
            }
            else
            {
                var requestBody = await new StreamReader(req.Body).ReadToEndAsync();
                tokenReq = JsonSerializer.Deserialize<TokenRequest>(requestBody, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            }

            // RFC 6749 2.3.1: clients may authenticate with HTTP Basic instead of form body.
            // oauth4webapi (client_secret_basic) sends client_id/client_secret ONLY in the header.
            if (tokenReq != null)
            {
                var authHeader = req.Headers["Authorization"].FirstOrDefault();
                if (!string.IsNullOrEmpty(authHeader) && authHeader.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        var credentials = Encoding.UTF8.GetString(Convert.FromBase64String(authHeader.Substring("Basic ".Length).Trim()));
                        var separatorIndex = credentials.IndexOf(':');
                        if (separatorIndex >= 0)
                        {
                            var headerClientId = credentials.Substring(0, separatorIndex);
                            var headerClientSecret = credentials.Substring(separatorIndex + 1);
                            if (string.IsNullOrEmpty(tokenReq.client_id)) tokenReq.client_id = headerClientId;
                            if (string.IsNullOrEmpty(tokenReq.client_secret)) tokenReq.client_secret = headerClientSecret;
                        }
                    }
                    catch (FormatException)
                    {
                        // Malformed Basic header; fall through to form-based validation.
                    }
                }
            }

            IActionResult result;
            try
            {
                if (tokenReq == null)
                {
                    result = new BadRequestObjectResult(new { error = "invalid_request" });
                }
                else
                {
                    result = await ProcessTokenRequestAsync(tokenReq);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unhandled exception during token request processing.");
                result = new ObjectResult(new { error = "server_error", error_description = ex.Message })
                {
                    StatusCode = StatusCodes.Status500InternalServerError
                };
            }

            try
            {
                string logCode = string.Empty;
                string grantType = tokenReq?.grant_type ?? string.Empty;

                if (tokenReq != null)
                {
                    if (tokenReq.grant_type == "refresh_token")
                    {
                        logCode = tokenReq.refresh_token;
                    }
                    else if (tokenReq.grant_type == "authorization_code")
                    {
                        logCode = tokenReq.code;
                    }
                    else if (tokenReq.grant_type == "personal_access_token" && !string.IsNullOrEmpty(tokenReq.token))
                    {
                        using (var sha256 = System.Security.Cryptography.SHA256.Create())
                        {
                            var hashedBytes = sha256.ComputeHash(System.Text.Encoding.UTF8.GetBytes(tokenReq.token));
                            logCode = Convert.ToHexString(hashedBytes).ToLower();
                        }
                    }
                }

                var log = new backend.Models.TokenRequestLog
                {
                    DateLogged = DateTime.UtcNow,
                    GrantType = grantType,
                    Code = logCode
                };

                if (result is OkObjectResult ok && ok.Value is TokenResponse tokenResp)
                {
                    log.IsError = false;
                    log.NewCode = tokenResp.RefreshToken ?? string.Empty;
                }
                else if (result is ObjectResult err && err.Value != null)
                {
                    log.IsError = true;
                    log.Reason = JsonSerializer.Serialize(err.Value);
                }

                // Detach any other tracked modified/deleted entities that might have failed
                if (log.IsError)
                {
                    _dbContext.ChangeTracker.Clear();
                }

                _dbContext.TokenRequestLogs.Add(log);
                await _dbContext.SaveChangesAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to persist token request log.");
            }

            return result;
        }

        private async Task<IActionResult> ProcessTokenRequestAsync(TokenRequest tokenReq)
        {
            // ── authorization_code grant ────────────────────────────────────────────
            if (tokenReq.grant_type == "authorization_code")
            {
                var validCode = await _authCodeService.ValidateAuthCodeAsync(
                    tokenReq.code, tokenReq.client_id, tokenReq.redirect_uri, tokenReq.code_verifier);

                if (validCode == null)
                    return new UnauthorizedObjectResult(new { error = "invalid_grant", error_description = "Authorization code is invalid or expired." });

                var user   = await _userService.GetByIdAsync(validCode.UserId);
                var client = await _clientService.GetByClientIdAsync(tokenReq.client_id);

                if (user == null || client == null)
                    return new UnauthorizedObjectResult(new { error = "invalid_grant", error_description = "User or client not found." });

                // Multi-tier Client Secret Validation:
                if (client.ClientSecrets != null && client.ClientSecrets.Any())
                {
                    // Confidential Client: MUST provide a valid secret
                    if (string.IsNullOrEmpty(tokenReq.client_secret) || !_clientService.VerifyClientSecret(tokenReq.client_secret, client.ClientSecrets))
                    {
                        return new UnauthorizedObjectResult(new { error = "invalid_client", error_description = "Client authentication failed." });
                    }
                }
                else
                {
                    // Public Client: MUST use PKCE
                    _logger.LogInformation("Client {ClientId} is public; requiring PKCE validation.", client.ClientId);
                    if (string.IsNullOrEmpty(validCode.CodeChallenge))
                    {
                        return new UnauthorizedObjectResult(new { error = "invalid_client", error_description = "Public clients must use PKCE." });
                    }
                }

                var sid = Guid.NewGuid().ToString();
                
                var scopesToUse = validCode.Scopes;
                if (!string.IsNullOrEmpty(tokenReq.scope))
                {
                    // T7 + partial grant: requested scopes are re-validated
                    // through the policy (IsScopeAuthorizedAsync delegates to
                    // IScopePolicy). The auth code is NOT a trust anchor.
                    // Partial grant: proceed with the verified subset when at
                    // least one requested api:// scope passes; reject whole
                    // only when api scopes were requested and none passed.
                    var requestedScopes = tokenReq.scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    var verifiedScopes = new List<string>();
                    var rejectedScopes = new List<string>();
                    foreach (var s in requestedScopes)
                    {
                        if (await _tokenService.IsScopeAuthorizedAsync(user, client, s))
                        {
                            verifiedScopes.Add(s);
                        }
                        else
                        {
                            rejectedScopes.Add(s);
                        }
                    }
                    if (requestedScopes.Any(s => s.StartsWith("api://")) &&
                        !verifiedScopes.Any(s => s.StartsWith("api://")))
                    {
                        return new BadRequestObjectResult(new { error = "invalid_scope", error_description = $"The scope '{rejectedScopes.First()}' is not allowed for this client or user." });
                    }
                    if (rejectedScopes.Count > 0)
                    {
                        _logger.LogWarning("Token request partially granted scopes for client {ClientId}, user {UserId}; dropped: {Rejected}",
                            client.ClientId, user.Id, string.Join(", ", rejectedScopes));
                    }
                    scopesToUse = string.Join(' ', verifiedScopes.Distinct());
                    _logger.LogInformation("Using specific scopes for access token: {Scopes}", scopesToUse);
                }

                var (accessToken, grantedScopes) = await _tokenService.GenerateAccessToken(user, client, scopesToUse, sid: sid);
                var refreshToken = await _tokenService.GenerateRefreshTokenAsync(user.Id, client.ClientId, validCode.Scopes, sid: sid);
                
                string? idToken = null;
                if (scopesToUse.Contains("openid"))
                {
                   idToken = _tokenService.GenerateIdToken(user, client, nonce: validCode.Nonce ?? "", sid: sid, scopes: grantedScopes);
                }


                return new OkObjectResult(new TokenResponse
                {
                    AccessToken  = accessToken,
                    IdToken      = idToken,
                    ExpiresIn    = 3600, // at least 1 hour
                    RefreshToken = refreshToken,
                    TokenType    = "Bearer",
                    Scope        = grantedScopes
                });
            }

            // ── refresh_token grant ─────────────────────────────────────────────────
            if (tokenReq.grant_type == "refresh_token")
            {
                if (string.IsNullOrEmpty(tokenReq.refresh_token) || string.IsNullOrEmpty(tokenReq.client_id))
                    return new BadRequestObjectResult(new { error = "invalid_request", error_description = "refresh_token and client_id are required." });

                var storedToken = await _tokenService.ValidateRefreshTokenAsync(tokenReq.refresh_token, tokenReq.client_id);
                if (storedToken == null)
                {
                    _logger.LogWarning("Refresh token validation failed for client {ClientId}. Token is invalid or expired.", tokenReq.client_id);
                    return new UnauthorizedObjectResult(new { error = "invalid_grant", error_description = "Refresh token is invalid or expired." });
                }

                var user   = await _userService.GetByIdAsync(storedToken.UserId);
                var client = await _clientService.GetByClientIdAsync(tokenReq.client_id);

                if (user == null || client == null)
                {
                    _logger.LogWarning("Refresh token validation failed. User or client not found for client {ClientId}.", tokenReq.client_id);
                    return new UnauthorizedObjectResult(new { error = "invalid_grant", error_description = "User or client not found." });
                }

                // Secret Validation for Refresh Token
                if (client.ClientSecrets != null && client.ClientSecrets.Any())
                {
                    if (string.IsNullOrEmpty(tokenReq.client_secret) || !_clientService.VerifyClientSecret(tokenReq.client_secret, client.ClientSecrets))
                    {
                        return new UnauthorizedObjectResult(new { error = "invalid_client", error_description = "Client authentication failed." });
                    }
                }
                else
                {
                    _logger.LogInformation("Client {ClientId} is public; skipping secret validation for refresh_token.", client.ClientId);
                }

                var sid = storedToken.Sid;
                if (string.IsNullOrEmpty(sid)) sid = Guid.NewGuid().ToString();

                var scopesToUse = storedToken.Scopes;
                if (!string.IsNullOrEmpty(tokenReq.scope))
                {
                    // T7 + partial grant: as with the code grant — the stored
                    // refresh token is not a trust anchor, and rejections drop
                    // scopes instead of failing the request unless no
                    // requested api:// scope survives.
                    var requestedScopes = tokenReq.scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    var verifiedScopes = new List<string>();
                    var rejectedScopes = new List<string>();
                    foreach (var s in requestedScopes)
                    {
                        if (await _tokenService.IsScopeAuthorizedAsync(user, client, s))
                        {
                            verifiedScopes.Add(s);
                        }
                        else
                        {
                            rejectedScopes.Add(s);
                        }
                    }
                    if (requestedScopes.Any(s => s.StartsWith("api://")) &&
                        !verifiedScopes.Any(s => s.StartsWith("api://")))
                    {
                        return new BadRequestObjectResult(new { error = "invalid_scope", error_description = $"The scope '{rejectedScopes.First()}' is not allowed for this client or user." });
                    }
                    if (rejectedScopes.Count > 0)
                    {
                        _logger.LogWarning("Refresh request partially granted scopes for client {ClientId}, user {UserId}; dropped: {Rejected}",
                            client.ClientId, user.Id, string.Join(", ", rejectedScopes));
                    }
                    scopesToUse = string.Join(' ', verifiedScopes.Distinct());
                    _logger.LogInformation("Using specific scopes for refresh-based access token: {Scopes}", scopesToUse);
                }

                var (newAccessToken, grantedScopes) = await _tokenService.GenerateAccessToken(user, client, scopesToUse, sid: sid);
                // Rotation marks the old token as a tombstone; a replay of that old
                // value is caught (and the session revoked) during validation.
                var newRefreshToken = await _tokenService.RotateRefreshTokenAsync(storedToken, sid: sid);


                string? idToken = null;
                if (grantedScopes != null && grantedScopes.Contains("openid"))
                {
                   idToken = _tokenService.GenerateIdToken(user, client, nonce: "", sid: sid, scopes: grantedScopes);
                }


                return new OkObjectResult(new TokenResponse
                {
                    AccessToken  = newAccessToken,
                    IdToken      = idToken,
                    ExpiresIn    = 3600, // at least 1 hour
                    RefreshToken = newRefreshToken,
                    TokenType    = "Bearer",
                    Scope        = grantedScopes
                });
            }

            // ── client_credentials grant ────────────────────────────────────────────
            if (tokenReq.grant_type == "client_credentials")
            {
                var client = await _clientService.GetByClientIdAsync(tokenReq.client_id);
                if (client == null)
                    return new UnauthorizedObjectResult(new { error = "invalid_client" });

                // Secret Validation is Mandatory for client_credentials
                if (client.ClientSecrets == null || !client.ClientSecrets.Any())
                {
                    return new UnauthorizedObjectResult(new { error = "invalid_client", error_description = "Client has no secrets configured." });
                }

                if (string.IsNullOrEmpty(tokenReq.client_secret) || !_clientService.VerifyClientSecret(tokenReq.client_secret, client.ClientSecrets))
                {
                    return new UnauthorizedObjectResult(new { error = "invalid_client", error_description = "Client authentication failed." });
                }

                var (accessToken, grantedScopes) = await _tokenService.GenerateClientAccessToken(client, tokenReq.scope);

                return new OkObjectResult(new TokenResponse
                {
                    AccessToken = accessToken,
                    ExpiresIn   = 3600, // 1 hour for machine tokens
                    TokenType   = "Bearer",
                    Scope       = grantedScopes
                });
            }

            // ── personal_access_token grant ──────────────────────────────────────────
            if (tokenReq.grant_type == "personal_access_token")
            {
                if (string.IsNullOrEmpty(tokenReq.token))
                {
                    return new BadRequestObjectResult(new { error = "invalid_request", error_description = "token parameter is required." });
                }

                var client = await _clientService.GetByClientIdAsync(tokenReq.client_id);
                if (client == null)
                {
                    return new UnauthorizedObjectResult(new { error = "invalid_client" });
                }



                // Hash the incoming raw PAT
                string tokenHash;
                using (var sha256 = SHA256.Create())
                {
                    var hashedBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(tokenReq.token));
                    tokenHash = Convert.ToHexString(hashedBytes).ToLower();
                }

                var pat = await _dbContext.PersonalAccessTokens
                    .FirstOrDefaultAsync(t => t.TokenHash == tokenHash);

                if (pat == null)
                {
                    return new UnauthorizedObjectResult(new { error = "invalid_grant", error_description = "Personal access token is invalid." });
                }

                if (pat.ExpiresAt.HasValue && pat.ExpiresAt.Value < DateTime.UtcNow)
                {
                    return new UnauthorizedObjectResult(new { error = "invalid_grant", error_description = "Personal access token has expired." });
                }

                var user = await _userService.GetByIdAsync(pat.UserId);
                if (user == null)
                {
                    return new UnauthorizedObjectResult(new { error = "invalid_grant", error_description = "User not found." });
                }

                // The scope parameter is strictly required
                if (string.IsNullOrEmpty(tokenReq.scope))
                {
                    return new BadRequestObjectResult(new { error = "invalid_request", error_description = "The scope parameter is required." });
                }

                // Resolve requested scopes. They must be a subset of the PAT's configured scopes.
                var patScopes = pat.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
                var requestedScopes = tokenReq.scope.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();

                foreach (var s in requestedScopes)
                {
                    if (!patScopes.Contains(s))
                    {
                        return new BadRequestObjectResult(new { error = "invalid_scope", error_description = $"The scope '{s}' is not granted by this personal access token." });
                    }
                }

                var finalScopes = new List<string>();
                int maxLifetime = 3600; // default for programmatic tokens

                foreach (var s in requestedScopes)
                {
                    string scopeClientId = client.ClientId;
                    string scopeName = s;

                    if (s.StartsWith("api://"))
                    {
                        var parts = s.Substring(6).Split('/');
                        if (parts.Length >= 2)
                        {
                            scopeClientId = parts[0];
                            scopeName = string.Join('/', parts.Skip(1));
                        }
                    }

                    bool isStandardScope = s == "openid" || s == "profile" || s == "email" || s == "offline_access";

                    if (scopeClientId != client.ClientId && !isStandardScope)
                    {
                        return new BadRequestObjectResult(new { error = "invalid_scope", error_description = $"The scope '{s}' does not belong to the requesting client." });
                    }

                    var scopeDef = await _dbContext.ApplicationScopes
                        .FirstOrDefaultAsync(sc => sc.ClientId == scopeClientId && sc.Name == scopeName);

                    if (scopeDef != null)
                    {
                        if (scopeDef.AllowPat == false)
                        {
                            return new BadRequestObjectResult(new { error = "invalid_scope", error_description = $"The scope '{s}' is not allowed to be requested by Personal Access Tokens." });
                        }

                        if (scopeDef.MaxAccessTokenLifetime.HasValue)
                        {
                            if (scopeDef.MaxAccessTokenLifetime.Value < maxLifetime)
                            {
                                maxLifetime = scopeDef.MaxAccessTokenLifetime.Value;
                            }
                        }
                    }

                    finalScopes.Add(s);
                }

                var scopesToUse = string.Join(' ', finalScopes.Distinct());

                // Generate signed access JWT using TokenService
                var sid = Guid.NewGuid().ToString();
                var (accessToken, grantedScopes) = await _tokenService.GenerateAccessToken(user, client, scopesToUse, sid: sid, lifetimeSeconds: maxLifetime);

                // Update LastUsedAt timestamp
                pat.LastUsedAt = DateTime.UtcNow;
                await _dbContext.SaveChangesAsync();

                string? idToken = null;
                if (scopesToUse.Contains("openid"))
                {
                    idToken = _tokenService.GenerateIdToken(user, client, nonce: "", sid: sid, scopes: grantedScopes);
                }

                return new OkObjectResult(new TokenResponse
                {
                    AccessToken = accessToken,
                    IdToken     = idToken,
                    ExpiresIn   = maxLifetime,
                    TokenType   = "Bearer",
                    Scope       = grantedScopes
                });
            }

            return new BadRequestObjectResult(new { error = "unsupported_grant_type" });
        }
    }
}

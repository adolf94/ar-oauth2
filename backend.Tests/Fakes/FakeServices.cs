using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using backend.Models;
using backend.Services;
using Microsoft.IdentityModel.Tokens;
using Passwordless;

namespace backend.Tests.Fakes;

/// <summary>Records created auth codes instead of persisting them.</summary>
public sealed class FakeAuthCodeService : IAuthCodeService
{
    public List<AuthCode> Created { get; } = [];

    /// <summary>When set, ValidateAuthCodeAsync returns this code.</summary>
    public AuthCode? CodeToReturn { get; set; }

    public Task<AuthCode> CreateAuthCodeAsync(string clientId, string userId, string redirectUri, string codeChallenge, string codeChallengeMethod, string scopes, string nonce = "")
    {
        var code = new AuthCode
        {
            Id = "code-123",
            ClientId = clientId,
            UserId = userId,
            RedirectUri = redirectUri,
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = codeChallengeMethod,
            Scopes = scopes,
            Nonce = nonce
        };
        Created.Add(code);
        return Task.FromResult(code);
    }

    public Task<AuthCode?> ValidateAuthCodeAsync(string code, string clientId, string redirectUri, string codeVerifier) =>
        Task.FromResult(CodeToReturn);
}

/// <summary>Returns the configured client for matching client_ids, else null.</summary>
public sealed class FakeClientService(Client? client) : IClientService
{
    public Task<Client?> GetByClientIdAsync(string clientId) =>
        Task.FromResult(client != null && client.ClientId == clientId ? client : null);

    public Task<List<Client>> GetAllClientsAsync() => throw new NotImplementedException();
    public Task<(Client Client, string PlainSecret)> CreateClientAsync(string clientId, List<string> redirectUris, List<string> allowedScopes, string? telegramBotClientId = null, string? telegramBotClientSecret = null) => throw new NotImplementedException();
    public Task<Client> CreatePublicClientAsync(string clientId, List<string> redirectUris, List<string> allowedScopes, string? telegramBotClientId = null, string? telegramBotClientSecret = null) => throw new NotImplementedException();
    public Task<string> AddSecretAsync(Guid id, string description) => throw new NotImplementedException();
    public bool VerifyClientSecret(string plainSecret, List<ClientSecret> secrets) => throw new NotImplementedException();
    public string GenerateSecret(int length = 32) => throw new NotImplementedException();
    public Task<bool> UpdateClientAsync(Guid id, List<string> redirectUris, List<string> allowedScopes, string? telegramBotClientId = null, string? telegramBotClientSecret = null) => throw new NotImplementedException();
    public Task<bool> DeleteClientAsync(Guid id) => throw new NotImplementedException();
    public Task<bool> DeleteSecretAsync(Guid clientId, string secretId) => throw new NotImplementedException();
}

/// <summary>Returns the configured user (when set) from the lookup methods under test.</summary>
public sealed class FakeUserService(User? user) : IUserService
{
    public Task<User?> GetByIdAsync(string id) =>
        Task.FromResult(user != null && user.Id == id ? user : null);
    public Task<User?> GetByEmailAsync(string email) =>
        Task.FromResult(user != null && user.Email == email ? user : null);
    public Task<User?> GetByExternalIdentityAsync(string provider, string providerId) =>
        Task.FromResult(user);

    public Task LinkTelegramIdentityAsync(User user, string telegramId, string? sub = null, string? name = null, string? email = null, string? phone = null, string? photoUrl = null) =>
        Task.CompletedTask;

    public Task<List<User>> GetAllUsersAsync() => throw new NotImplementedException();
    public Task<User> CreateUserAsync(string email, string? mobileNumber, List<string> roles, string? externalProvider = null, string? externalId = null, string? name = null, string? sub = null, string? externalEmail = null, string? externalMobileNumber = null, string? photoUrl = null) => throw new NotImplementedException();
    public Task<bool> DeleteUserAsync(string id) => throw new NotImplementedException();
    public Task<bool> UpdateUserAsync(User user) => throw new NotImplementedException();
    public Task SaveChangesAsync(bool force = true) => throw new NotImplementedException();
}

/// <summary>Session token "test-token" validates to the configured user id.
/// Token-endpoint tests configure <see cref="Policy"/> (real scope policy),
/// <see cref="StoredRefreshToken"/>, and inspect <see cref="AccessTokenScopeRequests"/>.</summary>
public sealed class FakeTokenService(string sessionUserId) : ITokenService
{
    public IScopePolicy? Policy { get; set; }
    public Token? StoredRefreshToken { get; set; }
    public List<string> AccessTokenScopeRequests { get; } = [];

    public ClaimsPrincipal? ValidateSessionToken(string token) =>
        token == "test-token"
            ? new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", sessionUserId)]))
            : null;

    public string GenerateSessionToken(User user) => "session-token";

    public Task<(string Token, string Scopes)> GenerateAccessToken(User user, Client client, string scopes, string? sid = null, int lifetimeSeconds = 3600)
    {
        AccessTokenScopeRequests.Add(scopes);
        return Task.FromResult(("access-token", scopes));
    }
    public Task<(string Token, string Scopes)> GenerateClientAccessToken(Client client, string requestedScopes) => throw new NotImplementedException();
    public ClaimsPrincipal? ValidateAccessToken(string jwt, string? audience = null) =>
        jwt == "valid-token"
            ? new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, sessionUserId)]))
            : null;
    public Task<string> GenerateRefreshTokenAsync(string userId, string clientId, string scopes, string? sid = null, DateTime? createdAt = null) =>
        Task.FromResult("refresh-token");
    public Task<Token?> ValidateRefreshTokenAsync(string tokenValue, string clientId) =>
        Task.FromResult(StoredRefreshToken);
    public Task<string> RotateRefreshTokenAsync(Token oldToken, string? sid = null) =>
        Task.FromResult("new-refresh-token");
    public Task RevokeSessionAsync(string sid) => throw new NotImplementedException();
    public string GenerateIdToken(User user, Client client, string nonce = "", string? sid = null, string scopes = "") => "id-token";
    public async Task<bool> IsScopeAuthorizedAsync(User user, Client client, string scope)
    {
        if (Policy == null) throw new NotImplementedException("FakeTokenService.Policy not configured");
        var result = await Policy.ValidateScopesAsync(user, client, [scope], ScopeFlow.UserAuthCode);
        return result.Granted.Contains(scope);
    }
    public string GenerateLinkToken(string telegramId, string clientId, string requestorId) => throw new NotImplementedException();
    public ClaimsPrincipal? ValidateLinkToken(string token) => throw new NotImplementedException();
}

/// <summary>No-op batch helper.</summary>
public sealed class FakeDbHelper : IDbHelper
{
    public Task SaveChangesAsync(bool force = true) => Task.CompletedTask;
    public void BeginBatch() { }
    public Task CommitBatchAsync() => Task.CompletedTask;
}

/// <summary>Fixed-key RSA fake for signing/validating test JWTs.</summary>
public sealed class FakeRsaKeyService(RsaSecurityKey key) : IRsaKeyService
{
    public RsaSecurityKey GetSigningKey() => key;
    public IEnumerable<RsaSecurityKey> GetValidationKeys() => [key];
    public IEnumerable<RsaKeyInfo> GetAllKeys() => [];
}

/// <summary>Passwordless fake: only authentication verification is implemented.</summary>
public sealed class FakePasswordlessClient(string userId) : IPasswordlessClient
{
    public Task<VerifiedUser> VerifyAuthenticationTokenAsync(string token, CancellationToken cancellationToken = default) =>
        Task.FromResult(new VerifiedUser(
            UserId: userId,
            CredentialId: [],
            Success: true,
            Timestamp: DateTime.UtcNow,
            RpId: "localhost",
            Origin: "https://localhost",
            Device: "test",
            Country: "US",
            Nickname: "test",
            ExpiresAt: DateTime.UtcNow.AddMinutes(5),
            TokenId: Guid.NewGuid(),
            Type: "public-key",
            Purpose: "webauthn"));

    public Task<Passwordless.Models.RegisterTokenResponse> CreateRegisterTokenAsync(RegisterOptions options, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task<Passwordless.Models.AuthenticationTokenResponse> GenerateAuthenticationTokenAsync(Passwordless.Models.AuthenticationOptions options, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task<Passwordless.UsersCount> GetUsersCountAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task<IReadOnlyList<Passwordless.PasswordlessUserSummary>> ListUsersAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task DeleteUserAsync(string userId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task<IReadOnlyList<Passwordless.AliasPointer>> ListAliasesAsync(string userId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task SetAliasAsync(Passwordless.Models.SetAliasRequest request, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task<IReadOnlyList<Passwordless.Credential>> ListCredentialsAsync(string userId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task DeleteCredentialAsync(string credentialId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task DeleteCredentialAsync(byte[] credentialId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task<Passwordless.Models.GetEventLogResponse> GetEventLogAsync(Passwordless.Models.GetEventLogRequest request, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    public Task SendMagicLinkAsync(Passwordless.Models.SendMagicLinkRequest request, CancellationToken cancellationToken = default) => throw new NotImplementedException();
}

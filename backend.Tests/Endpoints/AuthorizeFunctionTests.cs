using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using backend.Data;
using backend.Endpoints;
using backend.Models;
using backend.Services;
using backend.Tests.Data;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace backend.Tests;

/// <summary>
/// T6 authorize-boundary tests (tasks/todo.md): the skip_prompt auto-login
/// path in AuthorizeFunction must validate scopes via the policy before
/// minting an auth code — valid scopes proceed, bogus/unassigned scopes
/// redirect to error=invalid_scope with no code created. Prototype mode
/// (unknown client) fails closed for non-standard scopes.
/// </summary>
public class AuthorizeFunctionTests
{
    private const string RedirectUri = "https://app.example/callback";

    private readonly AppDbContext _db;
    private readonly ScopePolicyService _policy;
    private readonly User _user = new() { Id = "user-1", Name = "Ada", Email = "ada@example.com" };
    private readonly Client _client = new()
    {
        ClientId = "trillium",
        RedirectUris = [RedirectUri],
        AllowedScopes = ["api://trillium/user"],
        ClientSecrets = [new ClientSecret { HashedSecret = "x" }]
    };
    private readonly FakeAuthCodeService _authCodes = new();

    public AuthorizeFunctionTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"authorize-{Guid.NewGuid()}")
            .Options;
        _db = new TestAppDbContext(options);
        _db.Database.EnsureCreated();
        _policy = new ScopePolicyService(_db, NullLogger<ScopePolicyService>.Instance);
    }

    private void DefineSelfScope(bool isAdminApproved = false)
    {
        _db.ApplicationScopes.Add(new ApplicationScope { ClientId = "trillium", Name = "user", IsAdminApproved = isAdminApproved });
        _db.SaveChanges();
    }

    private AuthorizeFunction CreateSut(Client? knownClient)
    {
        return new AuthorizeFunction(
            NullLogger<AuthorizeFunction>.Instance,
            new FakeClientService(knownClient),
            _authCodes,
            new FakeTokenService(_user.Id),
            new FakeUserService(_user),
            _policy);
    }

    private static HttpRequest CreateRequest(string scope, bool prototype = false)
    {
        var ctx = new DefaultHttpContext();
        var qs = $"?client_id=trillium" +
                 $"&response_type=code" +
                 $"&redirect_uri={Uri.EscapeDataString(RedirectUri)}" +
                 $"&state=s1" +
                 $"&code_challenge=challenge" +
                 $"&code_challenge_method=S256" +
                 $"&scope={Uri.EscapeDataString(scope)}" +
                 $"&skip_prompt=true" +
                 (prototype ? "&prototype=true" : "");
        ctx.Request.QueryString = new QueryString(qs);
        ctx.Request.Headers.Cookie = "ar_auth_session=test-token";
        return ctx.Request;
    }

    [Fact]
    public async Task SkipPrompt_ValidScopes_CreatesAuthCodeAndRedirectsWithCode()
    {
        // Arrange
        DefineSelfScope(isAdminApproved: true);
        var sut = CreateSut(_client);

        // Act
        var result = await sut.Run(CreateRequest("openid api://trillium/user"));

        // Assert
        var redirect = Assert.IsType<RedirectResult>(result);
        Assert.Contains($"code=code-123", redirect.Url);
        Assert.Contains("state=s1", redirect.Url);
        var created = Assert.Single(_authCodes.Created);
        Assert.Equal("openid api://trillium/user", created.Scopes);
    }

    [Fact]
    public async Task SkipPrompt_BogusScope_RedirectsInvalidScope_AndCreatesNoCode()
    {
        // Arrange
        var sut = CreateSut(_client);

        // Act
        var result = await sut.Run(CreateRequest("openid api://trillium/garbage"));

        // Assert
        var redirect = Assert.IsType<RedirectResult>(result);
        Assert.Contains("/error?error=invalid_scope", redirect.Url);
        Assert.Empty(_authCodes.Created);
    }

    [Fact]
    public async Task SkipPrompt_UnassignedSelfScope_RedirectsInvalidScope()
    {
        // Arrange — defined but neither assigned nor admin-approved.
        DefineSelfScope(isAdminApproved: false);
        var sut = CreateSut(_client);

        // Act
        var result = await sut.Run(CreateRequest("openid api://trillium/user"));

        // Assert
        var redirect = Assert.IsType<RedirectResult>(result);
        Assert.Contains("error=invalid_scope", redirect.Url);
        Assert.Empty(_authCodes.Created);
    }

    [Fact]
    public async Task SkipPrompt_PrototypeUnknownClient_StandardScopes_CreateCode()
    {
        // Arrange
        var sut = CreateSut(knownClient: null);

        // Act
        var result = await sut.Run(CreateRequest("openid profile", prototype: true));

        // Assert
        var redirect = Assert.IsType<RedirectResult>(result);
        Assert.Contains("code=code-123", redirect.Url);
        Assert.Single(_authCodes.Created);
    }

    [Fact]
    public async Task SkipPrompt_PrototypeUnknownClient_NonStandardScope_FailsClosed()
    {
        // Arrange
        var sut = CreateSut(knownClient: null);

        // Act
        var result = await sut.Run(CreateRequest("openid api://trillium/user", prototype: true));

        // Assert
        var redirect = Assert.IsType<RedirectResult>(result);
        Assert.Contains("error=invalid_scope", redirect.Url);
        Assert.Empty(_authCodes.Created);
    }

    // ── Fakes ──────────────────────────────────────────────────────────────

    private sealed class FakeAuthCodeService : IAuthCodeService
    {
        public List<AuthCode> Created { get; } = [];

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
            throw new NotImplementedException();
    }

    private sealed class FakeClientService(Client? client) : IClientService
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

    private sealed class FakeUserService(User? user) : IUserService
    {
        public Task<User?> GetByIdAsync(string id) =>
            Task.FromResult(user != null && user.Id == id ? user : null);

        public Task<List<User>> GetAllUsersAsync() => throw new NotImplementedException();
        public Task<User?> GetByEmailAsync(string email) => throw new NotImplementedException();
        public Task<User?> GetByExternalIdentityAsync(string provider, string providerId) => throw new NotImplementedException();
        public Task<User> CreateUserAsync(string email, string? mobileNumber, List<string> roles, string? externalProvider = null, string? externalId = null, string? name = null, string? sub = null, string? externalEmail = null, string? externalMobileNumber = null, string? photoUrl = null) => throw new NotImplementedException();
        public Task<bool> DeleteUserAsync(string id) => throw new NotImplementedException();
        public Task<bool> UpdateUserAsync(User user) => throw new NotImplementedException();
        public Task SaveChangesAsync(bool force = true) => throw new NotImplementedException();
        public Task LinkTelegramIdentityAsync(User user, string telegramId, string? sub = null, string? name = null, string? email = null, string? phone = null, string? photoUrl = null) => throw new NotImplementedException();
    }

    private sealed class FakeTokenService(string sessionUserId) : ITokenService
    {
        public ClaimsPrincipal? ValidateSessionToken(string token) =>
            token == "test-token"
                ? new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", sessionUserId)]))
                : null;

        public Task<(string Token, string Scopes)> GenerateAccessToken(User user, Client client, string scopes, string? sid = null, int lifetimeSeconds = 3600) => throw new NotImplementedException();
        public Task<(string Token, string Scopes)> GenerateClientAccessToken(Client client, string requestedScopes) => throw new NotImplementedException();
        public ClaimsPrincipal? ValidateAccessToken(string jwt, string? audience = null) => throw new NotImplementedException();
        public Task<string> GenerateRefreshTokenAsync(string userId, string clientId, string scopes, string? sid = null, DateTime? createdAt = null) => throw new NotImplementedException();
        public Task<Token?> ValidateRefreshTokenAsync(string tokenValue, string clientId) => throw new NotImplementedException();
        public Task<string> RotateRefreshTokenAsync(Token oldToken, string? sid = null) => throw new NotImplementedException();
        public Task RevokeSessionAsync(string sid) => throw new NotImplementedException();
        public string GenerateIdToken(User user, Client client, string nonce = "", string? sid = null, string scopes = "") => throw new NotImplementedException();
        public Task<bool> IsScopeAuthorizedAsync(User user, Client client, string scope) => throw new NotImplementedException();
        public string GenerateSessionToken(User user) => throw new NotImplementedException();
        public string GenerateLinkToken(string telegramId, string clientId, string requestorId) => throw new NotImplementedException();
        public ClaimsPrincipal? ValidateLinkToken(string token) => throw new NotImplementedException();
    }
}

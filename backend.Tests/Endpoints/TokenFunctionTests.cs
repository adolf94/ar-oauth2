using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using backend.Data;
using backend.DTOs;
using backend.Endpoints;
using backend.Models;
using backend.Services;
using backend.Tests.Data;
using backend.Tests.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace backend.Tests;

/// <summary>
/// T7 tests (tasks/todo.md): the token endpoint must re-validate requested
/// scopes through the policy — a scope present in the auth code / stored
/// refresh token no longer passes by containment alone (the old
/// authorizedByCode/authorizedByToken short-circuit). With no scope param,
/// issuance filtering (T5) owns the decision and the endpoint proceeds.
/// </summary>
public class TokenFunctionTests
{
    private readonly AppDbContext _db;
    private readonly ScopePolicyService _policy;
    private readonly User _user = new() { Id = "user-1", Name = "Ada", Email = "ada@example.com" };
    private readonly Client _client = new()
    {
        ClientId = "trillium",
        RedirectUris = ["https://app.example/callback"],
        AllowedScopes = ["api://trillium/user"],
        ClientSecrets = [] // public client: PKCE path, no secret verification
    };
    private readonly FakeAuthCodeService _authCodes = new();
    private readonly FakeTokenService _tokens;

    public TokenFunctionTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"token-endpoint-{Guid.NewGuid()}")
            .Options;
        _db = new TestAppDbContext(options);
        _db.Database.EnsureCreated();
        _policy = new ScopePolicyService(_db, NullLogger<ScopePolicyService>.Instance);
        _tokens = new FakeTokenService(_user.Id) { Policy = _policy };
    }

    private void DefineSelfScope(bool isAdminApproved = false)
    {
        _db.ApplicationScopes.Add(new ApplicationScope { ClientId = "trillium", Name = "user", IsAdminApproved = isAdminApproved });
        _db.SaveChanges();
    }

    private TokenFunction CreateSut() =>
        new(
            NullLogger<TokenFunction>.Instance,
            _authCodes,
            _tokens,
            new FakeUserService(_user),
            new FakeClientService(_client),
            _db);

    private static HttpRequest CreateRequest(string json)
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(json));
        ctx.Request.ContentType = "application/json";
        return ctx.Request;
    }

    private void StageCode(string scopes)
    {
        _authCodes.CodeToReturn = new AuthCode
        {
            Id = "code-1",
            ClientId = "trillium",
            UserId = _user.Id,
            RedirectUri = "https://app.example/callback",
            CodeChallenge = "ch",
            CodeChallengeMethod = "S256",
            Scopes = scopes,
            Nonce = ""
        };
    }

    private static string CodeExchangeJson(string scope) =>
        "{\"grant_type\":\"authorization_code\",\"code\":\"code-1\",\"client_id\":\"trillium\"," +
        "\"redirect_uri\":\"https://app.example/callback\",\"code_verifier\":\"v\"," +
        $"\"scope\":\"{scope}\"}}";

    private static string RefreshJson(string scope) =>
        "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"rt-1\",\"client_id\":\"trillium\"," +
        $"\"scope\":\"{scope}\"}}";

    private static string? ErrorOf(IActionResult result) =>
        (result as ObjectResult)?.Value?.GetType().GetProperty("error")?.GetValue((result as ObjectResult).Value) as string;

    [Fact]
    public async Task CodeExchange_RequestedBogusScopePresentInCode_IsRejected()
    {
        // Arrange — code carries the bogus scope (e.g. minted pre-T6); the old
        // authorizedByCode containment check let it through.
        StageCode("openid api://trillium/garbage");

        // Act
        var result = await CreateSut().Run(CreateRequest(CodeExchangeJson("openid api://trillium/garbage")));

        // Assert
        Assert.IsType<BadRequestObjectResult>(result);
        Assert.Equal("invalid_scope", ErrorOf(result));
        Assert.Empty(_tokens.AccessTokenScopeRequests);
    }

    [Fact]
    public async Task CodeExchange_RequestedValidScope_Succeeds()
    {
        // Arrange
        DefineSelfScope(isAdminApproved: true);
        StageCode("openid api://trillium/user");

        // Act
        var result = await CreateSut().Run(CreateRequest(CodeExchangeJson("openid api://trillium/user")));

        // Assert
        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.Equal("openid api://trillium/user", Assert.IsType<TokenResponse>(ok.Value).Scope);
        Assert.Equal(["openid api://trillium/user"], _tokens.AccessTokenScopeRequests);
    }

    [Fact]
    public async Task CodeExchange_RequestedMixedValidAndBogusApiScopes_SucceedsWithGrantedSubset()
    {
        // Arrange — one api scope passes, one fails: proceed with subset.
        DefineSelfScope(isAdminApproved: true);
        StageCode("openid api://trillium/user api://trillium/garbage");

        // Act
        var result = await CreateSut().Run(CreateRequest(CodeExchangeJson("openid api://trillium/user api://trillium/garbage")));

        // Assert
        Assert.IsType<OkObjectResult>(result);
        Assert.Equal(["openid api://trillium/user"], _tokens.AccessTokenScopeRequests);
    }

    [Fact]
    public async Task CodeExchange_NoScopeParam_Proceeds_CodeScopesReachMinting()
    {
        // Arrange — no scope param: endpoint does not adjudicate; T5 issuance
        // filtering owns dropping (proven in GenerateAccessTokenTests).
        StageCode("openid api://trillium/garbage");

        // Act
        var result = await CreateSut().Run(CreateRequest(CodeExchangeJson("")));

        // Assert
        Assert.IsType<OkObjectResult>(result);
        Assert.Equal(["openid api://trillium/garbage"], _tokens.AccessTokenScopeRequests);
    }

    [Fact]
    public async Task Refresh_RequestedRevokedScopeInStoredToken_IsRejected()
    {
        // Arrange — scope was granted at issuance but the assignment was later
        // removed (definition exists, unassigned, not admin-approved). The old
        // authorizedByToken containment check let it through forever.
        DefineSelfScope(isAdminApproved: false);
        _tokens.StoredRefreshToken = new Token
        {
            UserId = _user.Id,
            ClientId = "trillium",
            Scopes = "openid api://trillium/user",
            Sid = "sid-1"
        };

        // Act
        var result = await CreateSut().Run(CreateRequest(RefreshJson("openid api://trillium/user")));

        // Assert
        Assert.IsType<BadRequestObjectResult>(result);
        Assert.Equal("invalid_scope", ErrorOf(result));
        Assert.Empty(_tokens.AccessTokenScopeRequests);
    }

    [Fact]
    public async Task Refresh_RequestedValidScope_Succeeds()
    {
        // Arrange
        DefineSelfScope(isAdminApproved: true);
        _tokens.StoredRefreshToken = new Token
        {
            UserId = _user.Id,
            ClientId = "trillium",
            Scopes = "openid api://trillium/user",
            Sid = "sid-1"
        };

        // Act
        var result = await CreateSut().Run(CreateRequest(RefreshJson("openid api://trillium/user")));

        // Assert
        Assert.IsType<OkObjectResult>(result);
        Assert.Equal(["openid api://trillium/user"], _tokens.AccessTokenScopeRequests);
    }

    [Fact]
    public async Task Refresh_NoScopeParam_Proceeds_CodeScopesReachMinting()
    {
        // Arrange
        _tokens.StoredRefreshToken = new Token
        {
            UserId = _user.Id,
            ClientId = "trillium",
            Scopes = "openid api://trillium/garbage",
            Sid = "sid-1"
        };

        // Act
        var result = await CreateSut().Run(CreateRequest(RefreshJson("")));

        // Assert
        Assert.IsType<OkObjectResult>(result);
        Assert.Equal(["openid api://trillium/garbage"], _tokens.AccessTokenScopeRequests);
    }
}

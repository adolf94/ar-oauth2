using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using backend.Data;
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
    public async Task SkipPrompt_MixedValidAndBogusApiScopes_CreatesCodeWithGrantedSubsetOnly()
    {
        // Arrange — partial grant: one api scope passes, one is bogus.
        DefineSelfScope(isAdminApproved: true);
        var sut = CreateSut(_client);

        // Act
        var result = await sut.Run(CreateRequest("openid api://trillium/user api://trillium/garbage"));

        // Assert
        var redirect = Assert.IsType<RedirectResult>(result);
        Assert.Contains("code=code-123", redirect.Url);
        var created = Assert.Single(_authCodes.Created);
        Assert.Equal("openid api://trillium/user", created.Scopes);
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

}

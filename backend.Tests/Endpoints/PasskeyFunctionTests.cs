using System;
using System.IO;
using System.Text;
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
/// T6 continuation (tasks/todo.md): PasskeyFunction must gate scopes before
/// minting the auth code — bogus scope → invalid_scope JSON and no code;
/// valid scope → code issued.
/// </summary>
public class PasskeyFunctionTests
{
    private readonly AppDbContext _db;
    private readonly ScopePolicyService _policy;
    private readonly User _user = new() { Id = "user-1", Name = "Ada", Email = "ada@example.com" };
    private readonly Client _client = new()
    {
        ClientId = "trillium",
        RedirectUris = ["https://app.example/callback"],
        AllowedScopes = ["api://trillium/user"],
        ClientSecrets = [new ClientSecret { HashedSecret = "x" }]
    };
    private readonly FakeAuthCodeService _authCodes = new();

    public PasskeyFunctionTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"passkey-{Guid.NewGuid()}")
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

    private PasskeyFunction CreateSut() =>
        new(
            NullLogger<PasskeyFunction>.Instance,
            new FakePasswordlessClient(_user.Id),
            new FakeUserService(_user),
            _authCodes,
            new FakeTokenService(_user.Id),
            new FakeDbHelper(),
            new FakeClientService(_client),
            _policy);

    private static HttpRequest CreateRequest(string scope)
    {
        var ctx = new DefaultHttpContext();
        var json = $$"""{"token":"tok","client_id":"trillium","redirect_uri":"https://app.example/callback","state":"s1","code_challenge":"ch","code_challenge_method":"S256","scope":"{{scope}}"}""";
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(json));
        ctx.Request.ContentType = "application/json";
        return ctx.Request;
    }

    [Fact]
    public async Task Login_BogusScope_ReturnsInvalidScope_AndCreatesNoCode()
    {
        // Arrange
        var sut = CreateSut();

        // Act
        var result = await sut.Login(CreateRequest("openid api://trillium/garbage"));

        // Assert
        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Equal("invalid_scope", badRequest.Value!.GetType().GetProperty("error")!.GetValue(badRequest.Value));
        Assert.Empty(_authCodes.Created);
    }

    [Fact]
    public async Task Login_UnassignedSelfScope_ReturnsInvalidScope()
    {
        // Arrange
        DefineSelfScope(isAdminApproved: false);
        var sut = CreateSut();

        // Act
        var result = await sut.Login(CreateRequest("openid api://trillium/user"));

        // Assert
        Assert.IsType<BadRequestObjectResult>(result);
        Assert.Empty(_authCodes.Created);
    }

    [Fact]
    public async Task Login_ValidScopes_IssuesCode()
    {
        // Arrange
        DefineSelfScope(isAdminApproved: true);
        var sut = CreateSut();

        // Act
        var result = await sut.Login(CreateRequest("openid api://trillium/user"));

        // Assert
        Assert.IsType<OkObjectResult>(result);
        var created = Assert.Single(_authCodes.Created);
        Assert.Equal("openid api://trillium/user", created.Scopes);
    }
}

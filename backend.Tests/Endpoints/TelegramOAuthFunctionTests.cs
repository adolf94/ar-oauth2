using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using backend.Configuration;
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
using Microsoft.IdentityModel.Tokens;

namespace backend.Tests;

/// <summary>
/// T6 continuation (tasks/todo.md): TelegramOAuthFunction callback must gate
/// scopes before minting the auth code. The relay-state JWT is signed with a
/// test RSA key; the Telegram token exchange is a fake HTTP handler returning
/// an (unsigned, parse-only) ID token — hermetic, no network.
/// </summary>
public class TelegramOAuthFunctionTests : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);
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

    public TelegramOAuthFunctionTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"telegram-{Guid.NewGuid()}")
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

    private TelegramOAuthFunction CreateSut() =>
        new(
            NullLogger<TelegramOAuthFunction>.Instance,
            _authCodes,
            new FakeUserService(_user),
            new FakeClientService(_client),
            new AppConfig
            {
                Jwt = new JwtConfig { Issuer = "https://auth.adolfrey.com/api" },
                Telegram = new TelegramConfig
                {
                    ClientId = "botid",
                    ClientSecret = "botsecret",
                    RedirectUri = "https://auth.adolfrey.com/api/login/telegram/callback"
                }
            },
            new FakeRsaKeyService(new RsaSecurityKey(_rsa)),
            new FakeHttpClientFactory(),
            new FakeTokenService(_user.Id),
            new FakeDbHelper(),
            _policy);

    private string CreateRelayState(string scope)
    {
        var handler = new JwtSecurityTokenHandler();
        var descriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(new List<Claim>
            {
                new("client_id", "trillium"),
                new("redirect_uri", "https://app.example/callback"),
                new("original_state", "s1"),
                new("code_challenge", "ch"),
                new("code_challenge_method", "S256"),
                new("nonce", ""),
                new("scope", scope)
            }),
            Expires = DateTime.UtcNow.AddMinutes(15),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(_rsa), SecurityAlgorithms.RsaSha256)
        };
        return handler.WriteToken(handler.CreateToken(descriptor));
    }

    private static string CreateTelegramIdToken()
    {
        var handler = new JwtSecurityTokenHandler();
        var token = new JwtSecurityToken(
            claims:
            [
                new Claim("sub", "tg-1"),
                new Claim("id", "tg-1"),
                new Claim("email", "ada@example.com"),
                new Claim("given_name", "Ada")
            ],
            expires: DateTime.UtcNow.AddMinutes(5));
        return handler.WriteToken(token);
    }

    private HttpRequest CreateRequest(string scope)
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.QueryString = new QueryString("?code=abc123");
        ctx.Request.Headers.Cookie = $"tg_relay_state={CreateRelayState(scope)}";
        return ctx.Request;
    }

    [Fact]
    public async Task Callback_BogusScope_ReturnsInvalidScope_AndCreatesNoCode()
    {
        // Arrange
        var sut = CreateSut();

        // Act
        var result = await sut.Callback(CreateRequest("openid api://trillium/garbage"));

        // Assert
        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Equal("invalid_scope", badRequest.Value!.GetType().GetProperty("error")!.GetValue(badRequest.Value));
        Assert.Empty(_authCodes.Created);
    }

    [Fact]
    public async Task Callback_ValidScopes_RedirectsWithCode()
    {
        // Arrange
        DefineSelfScope(isAdminApproved: true);
        var sut = CreateSut();

        // Act
        var result = await sut.Callback(CreateRequest("openid api://trillium/user"));

        // Assert
        var redirect = Assert.IsType<RedirectResult>(result);
        Assert.Contains("code=code-123", redirect.Url);
        Assert.Contains("provider=telegram", redirect.Url);
        var created = Assert.Single(_authCodes.Created);
        Assert.Equal("openid api://trillium/user", created.Scopes);
    }

    public void Dispose() => _rsa.Dispose();

    private sealed class FakeHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name = null!) =>
            new(new FakeTelegramHandler(), disposeHandler: false);

        private sealed class FakeTelegramHandler : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var json = "{\"access_token\":\"at\",\"id_token\":\"" + CreateTelegramIdToken() + "\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json")
                });
            }
        }
    }
}

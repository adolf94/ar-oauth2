using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using backend.Configuration;
using backend.Data;
using backend.Models;
using backend.Services;
using backend.Tests.Data;
using backend.Tests.Fakes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;

namespace backend.Tests;

/// <summary>
/// T5 issuance-backstop tests (tasks/todo.md): GenerateAccessToken /
/// GenerateClientAccessToken must mint only policy-granted scopes, whatever
/// string reaches them — bogus, unassigned, or client-only scopes are dropped
/// (and logged), never minted. Admin-approved scopes are auto-granted only
/// when they pass the policy (allowlisted), preserving the legacy convenience
/// under fail-closed rules.
/// </summary>
public class GenerateAccessTokenTests : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly AppDbContext _db;
    private readonly TokenService _sut;
    private readonly User _user = new() { Id = "user-1", Name = "Ada", Email = "ada@example.com" };
    private readonly Client _client = new()
    {
        ClientId = "trillium",
        AllowedScopes = ["api://trillium/user", "manage:notes", "api://notesapp/read"]
    };

    public GenerateAccessTokenTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"issuance-{Guid.NewGuid()}")
            .Options;
        _db = new TestAppDbContext(options);
        _db.Database.EnsureCreated();
        var policy = new ScopePolicyService(_db, NullLogger<ScopePolicyService>.Instance);

        _sut = new TokenService(
            _db,
            new FakeRsaKeyService(new RsaSecurityKey(_rsa)),
            new AppConfig { Jwt = new JwtConfig { Issuer = "https://auth.adolfrey.com" } },
            new FakeDbHelper(),
            NullLogger<TokenService>.Instance,
            policy);
    }

    private void DefineScope(string name, string clientId = "trillium", bool isAdminApproved = false, bool? isClientOnly = false)
    {
        _db.ApplicationScopes.Add(new ApplicationScope
        {
            ClientId = clientId,
            Name = name,
            IsAdminApproved = isAdminApproved,
            IsClientOnly = isClientOnly
        });
        _db.SaveChanges();
    }

    private void AssignScope(string userId, string scope, string clientId = "trillium")
    {
        _db.UserClientScopes.Add(new UserClientScope { UserId = userId, ClientId = clientId, Scope = scope });
        _db.SaveChanges();
    }

    private void DefineTrust(string scopeName, string targetClientId = "notesapp", bool isApproved = true)
    {
        _db.CrossAppTrusts.Add(new CrossAppTrust
        {
            RequestingClientId = "trillium",
            TargetClientId = targetClientId,
            ScopeName = scopeName,
            IsApproved = isApproved
        });
        _db.SaveChanges();
    }

    private static JwtSecurityToken Decode(string token) => new JwtSecurityTokenHandler().ReadJwtToken(token);

    private static IEnumerable<string> Roles(JwtSecurityToken jwt) =>
        jwt.Claims.Where(c => c.Type == "role").Select(c => c.Value);

    // ── User access tokens ─────────────────────────────────────────────────

    [Fact]
    public async Task ValidRequestedScopes_MintedVerbatim()
    {
        // Arrange
        DefineScope("user");
        AssignScope(_user.Id, "user");
        DefineScope("manage:notes");
        AssignScope(_user.Id, "manage:notes");

        // Act
        var (token, scopes) = await _sut.GenerateAccessToken(
            _user, _client, "openid api://trillium/user manage:notes");

        // Assert
        Assert.Equal("openid api://trillium/user manage:notes", scopes);
        Assert.Equal(scopes, Decode(token).Payload["scope"]);
    }

    [Fact]
    public async Task BogusSelfScope_IsDropped()
    {
        // Arrange — the old bypass minted this unconditionally.
        // Act
        var (token, scopes) = await _sut.GenerateAccessToken(_user, _client, "openid api://trillium/garbage");

        // Assert
        Assert.Equal("openid", scopes);
        Assert.Equal("openid", Decode(token).Payload["scope"]);
        Assert.DoesNotContain("api://trillium/garbage", Roles(Decode(token)));
    }

    [Fact]
    public async Task UnassignedSelfScope_IsDropped()
    {
        // Arrange
        DefineScope("user");

        // Act
        var (_, scopes) = await _sut.GenerateAccessToken(_user, _client, "openid api://trillium/user");

        // Assert
        Assert.Equal("openid", scopes);
    }

    [Fact]
    public async Task ClientOnlyPlainScope_IsDroppedInUserToken()
    {
        // Arrange
        _client.AllowedScopes.Add("svc:internal");
        DefineScope("svc:internal", isClientOnly: true);
        AssignScope(_user.Id, "svc:internal");

        // Act
        var (_, scopes) = await _sut.GenerateAccessToken(_user, _client, "openid svc:internal");

        // Assert
        Assert.Equal("openid", scopes);
    }

    [Fact]
    public async Task UndefinedPlainScope_IsDropped()
    {
        // Arrange
        _client.AllowedScopes.Add("nope");

        // Act
        var (_, scopes) = await _sut.GenerateAccessToken(_user, _client, "openid nope");

        // Assert
        Assert.Equal("openid", scopes);
    }

    [Fact]
    public async Task AdminApprovedScope_NotRequested_IsAutoGrantedWhenAllowlisted()
    {
        // Arrange — legacy convenience preserved: admin-approved scopes ride
        // every user token, now only through the policy.
        DefineScope("user", isAdminApproved: true);

        // Act
        var (token, scopes) = await _sut.GenerateAccessToken(_user, _client, "openid");

        // Assert
        Assert.Contains("api://trillium/user", scopes.Split(' '));
        Assert.Contains("api://trillium/user", Roles(Decode(token)));
    }

    [Fact]
    public async Task AdminApprovedScope_NotAllowlisted_IsAutoGrantedViaDefinition()
    {
        // Arrange — T8 simplification: definition on the requesting client is
        // the opt-in, so the implicit auto-grant mints without an allowlist entry.
        DefineScope("user", isAdminApproved: true);
        _client.AllowedScopes.Remove("api://trillium/user");

        // Act
        var (_, scopes) = await _sut.GenerateAccessToken(_user, _client, "openid");

        // Assert
        Assert.Contains("api://trillium/user", scopes.Split(' '));
    }

    [Fact]
    public async Task CrossScope_TrustedAssigned_GrantedWithTargetAudience()
    {
        // Arrange — no allowlist entry needed for cross-app (trust governs, T8 revision).
        _client.AllowedScopes.Remove("api://notesapp/read");
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");

        // Act
        var (token, scopes) = await _sut.GenerateAccessToken(_user, _client, "openid api://notesapp/read");

        // Assert
        Assert.Equal("openid api://notesapp/read", scopes);
        Assert.Contains("notesapp", Decode(token).Audiences);
    }

    [Fact]
    public async Task CrossScope_Untrusted_DroppedWithoutAudience()
    {
        // Arrange
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");

        // Act
        var (token, scopes) = await _sut.GenerateAccessToken(_user, _client, "openid api://notesapp/read");

        // Assert
        Assert.Equal("openid", scopes);
        Assert.DoesNotContain("notesapp", Decode(token).Audiences);
    }

    [Fact]
    public async Task AssignedButNotRequestedScope_DoesNotBecomeRoleClaim()
    {
        // Arrange — legacy added every assignment as a role claim whether or
        // not the scope was granted/requested; the backstop ties roles to the
        // granted set.
        DefineScope("manage:notes");
        AssignScope(_user.Id, "manage:notes");

        // Act
        var (token, _) = await _sut.GenerateAccessToken(_user, _client, "openid");

        // Assert
        Assert.DoesNotContain("manage:notes", Roles(Decode(token)));
    }

    // ── Client-credentials tokens ──────────────────────────────────────────

    [Fact]
    public async Task ClientToken_RequestClientOnlyApiForm_Granted()
    {
        // Arrange
        _client.AllowedScopes.Add("api://trillium/svc");
        DefineScope("svc", isClientOnly: true);

        // Act
        var (token, scopes) = await _sut.GenerateClientAccessToken(_client, "api://trillium/svc");

        // Assert
        Assert.Equal("api://trillium/svc", scopes);
        Assert.Equal("api://trillium/svc", Decode(token).Payload["scope"]);
    }

    [Fact]
    public async Task ClientToken_RequestNonClientOnly_Dropped()
    {
        // Arrange
        DefineScope("user", isAdminApproved: true);

        // Act
        var (_, scopes) = await _sut.GenerateClientAccessToken(_client, "api://trillium/user");

        // Assert
        Assert.Equal(string.Empty, scopes);
    }

    [Fact]
    public async Task ClientToken_EmptyRequest_GrantsAllDefinedClientOnlyScopes()
    {
        // Arrange — own client-only scopes + trusted cross-app client-only;
        // definitions are the opt-in (T8 simplification), allowlist unused.
        _client.AllowedScopes.Add("api://trillium/svc");
        DefineScope("svc", isClientOnly: true);
        DefineScope("hidden", isClientOnly: true);
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp", isClientOnly: true);

        // Act
        var (token, scopes) = await _sut.GenerateClientAccessToken(_client, "");

        // Assert
        var granted = scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains("api://trillium/svc", granted);
        Assert.Contains("api://notesapp/read", granted);
        Assert.Contains("api://trillium/hidden", granted);
        Assert.Contains("notesapp", Decode(token).Audiences);
    }

    [Fact]
    public async Task ClientToken_RequestUntrustedCrossScope_Dropped()
    {
        // Arrange
        DefineScope("read", clientId: "notesapp", isClientOnly: true);

        // Act
        var (_, scopes) = await _sut.GenerateClientAccessToken(_client, "api://notesapp/read");

        // Assert
        Assert.Equal(string.Empty, scopes);
    }

    public void Dispose() => _rsa.Dispose();
}

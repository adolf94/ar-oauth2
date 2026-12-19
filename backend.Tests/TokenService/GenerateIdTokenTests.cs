using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Security.Claims;
using backend.Configuration;
using backend.Models;
using backend.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;

namespace backend.Tests;

/// <summary>
/// Tests for TokenService.GenerateIdToken — specifically that the granted
/// scopes appear on the ID token when provided, and are absent (never an
/// empty claim) when they are not. See docs/plans/ar-auth-scope-work/01-id-token-scope-claim.md.
/// </summary>
public class GenerateIdTokenTests : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly TokenService _sut;
    private readonly User _user;
    private readonly Client _client;

    public GenerateIdTokenTests()
    {
        var signingKey = new RsaSecurityKey(_rsa)
        {
            KeyId = "test-key"
        };

        _sut = new TokenService(
            dbContext: null!, // GenerateIdToken does not touch the database
            rsaKeyService: new FakeRsaKeyService(signingKey),
            appConfig: new AppConfig { Jwt = new JwtConfig { Issuer = "https://auth.adolfrey.com" } },
            dbHelper: null!, // GenerateIdToken does not touch the database
            logger: NullLogger<TokenService>.Instance,
            scopePolicy: null!); // GenerateIdToken does not consult the scope policy

        _user = new User
        {
            Id = "user-123",
            Name = "Ada Lovelace",
            Email = "ada@example.com"
        };

        _client = new Client { ClientId = "trillium" };
    }

    [Fact]
    public void EmitsScopeClaim_WhenScopesProvided()
    {
        // Arrange
        const string grantedScopes = "openid profile email api://trillium/user";

        // Act
        var token = _sut.GenerateIdToken(_user, _client, nonce: "", sid: null, scopes: grantedScopes);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);

        // Assert
        Assert.Equal(grantedScopes, jwt.Payload["scope"]);
    }

    [Fact]
    public void OmitsScopeClaim_WhenScopesEmpty()
    {
        // Act — default parameter, as used by any caller that does not pass scopes
        var token = _sut.GenerateIdToken(_user, _client);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);

        // Assert — strict validators (e.g. oauth4webapi-based) object to an
        // unexpected/empty claim; the claim must be absent, not empty.
        Assert.False(jwt.Payload.TryGetValue("scope", out _));
    }

    [Fact]
    public void OmitsScopeClaim_WhenScopesNull()
    {
        // Act
        var token = _sut.GenerateIdToken(_user, _client, scopes: null!);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);

        // Assert
        Assert.False(jwt.Payload.TryGetValue("scope", out _));
    }

    [Fact]
    public void PreservesExistingClaims_WhenScopesProvided()
    {
        // Arrange
        const string grantedScopes = "openid profile email api://trillium/user";

        // Act
        var token = _sut.GenerateIdToken(_user, _client, nonce: "n-abc", sid: "sid-1", scopes: grantedScopes);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);

        // Assert
        Assert.Equal(_user.Id, jwt.Subject);
        Assert.Equal(_user.Name, jwt.Payload["name"]);
        Assert.Equal(_user.Email, jwt.Payload["email"]);
        Assert.Equal("n-abc", jwt.Payload["nonce"]);
        Assert.Equal("sid-1", jwt.Payload["sid"]);
        Assert.Equal("https://auth.adolfrey.com", jwt.Issuer);
        Assert.Equal(_client.ClientId, jwt.Audiences.Single());
        Assert.Equal(grantedScopes, jwt.Payload["scope"]);
    }

    [Fact]
    public void OmitsNonceClaim_WhenNonceNotSent()
    {
        // Regression guard for the existing oauth4webapi behaviour: no nonce
        // claim at all when the RP did not send one.
        var token = _sut.GenerateIdToken(_user, _client, nonce: "", sid: null, scopes: "");
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);

        Assert.False(jwt.Payload.TryGetValue("nonce", out _));
        Assert.False(jwt.Payload.TryGetValue("scope", out _));
    }

    [Fact]
    public void ProducesValidSignature_WhenScopesProvided()
    {
        // Arrange
        var validationParams = new TokenValidationParameters
        {
            ValidIssuer = "https://auth.adolfrey.com",
            ValidAudience = _client.ClientId,
            IssuerSigningKey = new RsaSecurityKey(_rsa),
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true
        };

        // Act
        var token = _sut.GenerateIdToken(_user, _client, scopes: "openid api://trillium/user");

        // Assert — throws if signature/issuer/audience/lifetime are invalid
        var principal = new JwtSecurityTokenHandler().ValidateToken(token, validationParams, out _);
        Assert.Equal(_user.Id, principal.FindFirst(ClaimTypes.NameIdentifier)?.Value);
        Assert.Equal("openid api://trillium/user", principal.FindFirst("scope")?.Value);
    }

    public void Dispose() => _rsa.Dispose();

    private sealed class FakeRsaKeyService(RsaSecurityKey key) : IRsaKeyService
    {
        public RsaSecurityKey GetSigningKey() => key;
        public IEnumerable<RsaSecurityKey> GetValidationKeys() => [key];
        public IEnumerable<RsaKeyInfo> GetAllKeys() => [];
    }
}

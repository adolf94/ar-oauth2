using System;
using System.Text.Json;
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
/// Tests for GET /api/pat/clients (controller for the PAT creation dialog's
/// client selector): returns, sorted, each client that has PAT-allowable
/// scopes, with full api:// scope names. Authenticated users only.
/// </summary>
public class PatEndpointsTests
{
    private readonly AppDbContext _db;
    private readonly PatEndpoints _sut;

    public PatEndpointsTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"pat-clients-{Guid.NewGuid()}")
            .Options;
        _db = new TestAppDbContext(options);
        _db.Database.EnsureCreated();

        _sut = new PatEndpoints(
            NullLogger<PatEndpoints>.Instance,
            _db,
            new FakeTokenService("user-1"),
            new FakeUserService(null));
    }

    private void DefineScope(string clientId, string name, bool allowPat)
    {
        _db.ApplicationScopes.Add(new ApplicationScope
        {
            ClientId = clientId,
            Name = name,
            AllowPat = allowPat
        });
        _db.SaveChanges();
    }

    private static HttpRequest CreateRequest(string? bearerToken)
    {
        var ctx = new DefaultHttpContext();
        if (bearerToken != null)
            ctx.Request.Headers.Authorization = $"Bearer {bearerToken}";
        return ctx.Request;
    }

    [Fact]
    public async Task ListPatClients_ReturnsSortedClientsWithAllowPatScopesOnly()
    {
        // Arrange
        DefineScope("app-b", "files:create", allowPat: true);
        DefineScope("app-a", "user", allowPat: true);
        DefineScope("app-a", "secret", allowPat: false);
        DefineScope("app-b", "admin", allowPat: true);
        DefineScope("app-c", "thing", allowPat: false);

        // Act
        var result = await _sut.ListPatClients(CreateRequest("valid-token"));

        // Assert
        var ok = Assert.IsType<OkObjectResult>(result);
        var json = JsonSerializer.Serialize(ok.Value);
        using var doc = JsonDocument.Parse(json);
        var clients = doc.RootElement;

        Assert.Equal(2, clients.GetArrayLength());
        Assert.Equal("app-a", clients[0].GetProperty("clientId").GetString());
        Assert.Equal("api://app-a/user", clients[0].GetProperty("scopes")[0].GetString());
        Assert.Equal("app-b", clients[1].GetProperty("clientId").GetString());
        var appBScopes = clients[1].GetProperty("scopes");
        Assert.Equal(2, appBScopes.GetArrayLength());
        Assert.Equal("api://app-b/admin", appBScopes[0].GetString());
        Assert.Equal("api://app-b/files:create", appBScopes[1].GetString());
        Assert.DoesNotContain("secret", json);
        Assert.DoesNotContain("app-c", json);
    }

    [Fact]
    public async Task ListPatClients_NoToken_IsUnauthorized()
    {
        // Act
        var result = await _sut.ListPatClients(CreateRequest(null));

        // Assert
        Assert.IsType<UnauthorizedObjectResult>(result);
    }

    [Fact]
    public async Task ListPatClients_BadToken_IsUnauthorized()
    {
        // Act
        var result = await _sut.ListPatClients(CreateRequest("wrong-token"));

        // Assert
        Assert.IsType<UnauthorizedObjectResult>(result);
    }
}

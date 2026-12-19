using System;
using System.Threading.Tasks;
using backend.Data;
using backend.Models;
using backend.Services;
using backend.Tests.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace backend.Tests;

/// <summary>
/// T1 seam tests (tasks/todo.md): the scope policy grants the standard OIDC
/// scopes unconditionally. Non-standard scopes land in T2–T4.
/// </summary>
public class ScopePolicyServiceTests
{
    private readonly ScopePolicyService _sut;
    private readonly User _user = new() { Id = "user-1", Name = "Ada", Email = "ada@example.com" };
    private readonly Client _client = new() { ClientId = "trillium" };

    public ScopePolicyServiceTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"scope-policy-{Guid.NewGuid()}")
            .Options;
        var db = new TestAppDbContext(options);
        db.Database.EnsureCreated();

        _sut = new ScopePolicyService(db, NullLogger<ScopePolicyService>.Instance);
    }

    [Theory]
    [InlineData("openid")]
    [InlineData("profile")]
    [InlineData("email")]
    [InlineData("offline_access")]
    public async Task StandardOidcScope_IsGranted(string scope)
    {
        // Act
        var result = await _sut.ValidateScopesAsync(_user, _client, [scope], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal([scope], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task StandardScopes_Together_PreserveRequestOrder()
    {
        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, _client, ["email", "openid", "profile"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["email", "openid", "profile"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task DuplicateScopes_AreGrantedOnce()
    {
        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, _client, ["openid", "openid"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["openid"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task EmptyRequest_YieldsEmptyResult()
    {
        // Act
        var result = await _sut.ValidateScopesAsync(_user, _client, [], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Empty(result.Rejected);
    }
}

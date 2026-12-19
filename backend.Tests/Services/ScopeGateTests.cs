using System;
using System.Linq;
using System.Threading.Tasks;
using backend.Data;
using backend.Models;
using backend.Services;
using backend.Tests.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace backend.Tests;

/// <summary>
/// T6 gate helper tests (tasks/todo.md): ScopeGate splits the raw scope
/// string and runs the policy; for an unknown client (e.g. prototype mode)
/// only standard OIDC scopes pass — fail closed.
/// </summary>
public class ScopeGateTests
{
    private readonly AppDbContext _db;
    private readonly ScopePolicyService _policy;
    private readonly User _user = new() { Id = "user-1", Name = "Ada", Email = "ada@example.com" };

    public ScopeGateTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"scope-gate-{Guid.NewGuid()}")
            .Options;
        _db = new TestAppDbContext(options);
        _db.Database.EnsureCreated();
        _policy = new ScopePolicyService(_db, NullLogger<ScopePolicyService>.Instance);
    }

    [Fact]
    public async Task KnownClient_ValidScopes_NoRejections()
    {
        // Arrange
        _db.ApplicationScopes.Add(new ApplicationScope { ClientId = "trillium", Name = "user", IsAdminApproved = true });
        await _db.SaveChangesAsync();
        var client = new Client { ClientId = "trillium", AllowedScopes = ["api://trillium/user"] };

        // Act
        var result = await ScopeGate.ValidateUserScopesAsync(_policy, _user, client, "openid api://trillium/user");

        // Assert
        Assert.Empty(result.Rejected);
        Assert.Equal(["openid", "api://trillium/user"], result.Granted);
    }

    [Fact]
    public async Task KnownClient_BogusScope_RejectedWithReason()
    {
        // Arrange
        var client = new Client { ClientId = "trillium", AllowedScopes = [] };

        // Act
        var result = await ScopeGate.ValidateUserScopesAsync(_policy, _user, client, "openid api://trillium/garbage");

        // Assert
        Assert.Single(result.Rejected);
        Assert.Equal("api://trillium/garbage", result.Rejected[0].Scope);
        Assert.Contains("api://trillium/garbage", ScopeGate.DescribeRejections(result));
    }

    [Fact]
    public async Task UnknownClient_StandardScopesOnly_Pass()
    {
        // Act
        var result = await ScopeGate.ValidateUserScopesAsync(_policy, _user, client: null, "openid profile email");

        // Assert
        Assert.Empty(result.Rejected);
        Assert.Equal(["openid", "profile", "email"], result.Granted);
    }

    [Fact]
    public async Task UnknownClient_NonStandardScope_FailsClosed()
    {
        // Act
        var result = await ScopeGate.ValidateUserScopesAsync(_policy, _user, client: null, "openid api://trillium/user");

        // Assert
        Assert.Equal(["openid"], result.Granted);
        Assert.Single(result.Rejected);
        Assert.Equal("scope cannot be validated for an unknown client", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task EmptyScope_NoRejections()
    {
        // Act
        var result = await ScopeGate.ValidateUserScopesAsync(_policy, _user, client: null, "");

        // Assert
        Assert.Empty(result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Theory]
    // requested, granted, shouldReject
    [InlineData("openid api://trillium/user", "openid api://trillium/user", false)] // all pass
    [InlineData("openid api://trillium/user api://trillium/garbage", "openid api://trillium/user", false)] // one api passes -> partial grant
    [InlineData("openid api://trillium/garbage", "openid", true)] // api requested, none pass -> reject
    [InlineData("api://trillium/garbage", "", true)] // only api, fails -> reject
    [InlineData("openid", "openid", false)] // no api requested
    [InlineData("openid bogus-plain", "openid", false)] // plain fails, no api requested -> proceed with subset
    [InlineData("", "", false)]
    public void ShouldRejectRequest_ApiPartialGrantRule(string requested, string granted, bool shouldReject)
    {
        // Arrange
        var requestedScopes = ScopeGate.Split(requested);
        var result = new ScopeValidationResult(
            ScopeGate.Split(granted),
            requestedScopes.Except(ScopeGate.Split(granted))
                .Select(s => new ScopeRejection(s, "x")).ToList());

        // Act
        var actual = ScopeGate.ShouldRejectRequest(requestedScopes, result);

        // Assert
        Assert.Equal(shouldReject, actual);
    }
}

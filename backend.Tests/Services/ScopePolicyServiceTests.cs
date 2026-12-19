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
    private readonly AppDbContext _db;
    private readonly ScopePolicyService _sut;
    private readonly User _user = new() { Id = "user-1", Name = "Ada", Email = "ada@example.com" };
    private readonly Client _client = new() { ClientId = "trillium" };

    public ScopePolicyServiceTests()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"scope-policy-{Guid.NewGuid()}")
            .Options;
        _db = new TestAppDbContext(options);
        _db.Database.EnsureCreated();

        _sut = new ScopePolicyService(_db, NullLogger<ScopePolicyService>.Instance);
    }

    private Client ClientAllowing(params string[] allowedScopes) =>
        new() { ClientId = "trillium", AllowedScopes = [.. allowedScopes] };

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
        _db.UserClientScopes.Add(new UserClientScope
        {
            UserId = userId,
            ClientId = clientId,
            Scope = scope
        });
        _db.SaveChanges();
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

    // ── T2: plain (non-api://) scopes ──────────────────────────────────────

    [Fact]
    public async Task PlainScope_AssignedAndAllowlisted_IsGranted()
    {
        // Arrange
        DefineScope("manage:notes");
        AssignScope(_user.Id, "manage:notes");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("manage:notes"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["manage:notes"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task PlainScope_AdminApprovedAndAllowlisted_IsGrantedWithoutAssignment()
    {
        // Arrange — no UserClientScopes row; admin-approved auto-grants.
        DefineScope("manage:notes", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("manage:notes"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["manage:notes"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task PlainScope_ClientOnly_IsRejectedInUserFlow_EvenWhenAssigned()
    {
        // Arrange — client-only scopes cannot ride a user session, assignment or not.
        DefineScope("svc:internal", isClientOnly: true);
        AssignScope(_user.Id, "svc:internal");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("svc:internal"), ["svc:internal"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Single(result.Rejected);
        Assert.Equal("client-only scope cannot be granted in a user flow", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task PlainScope_Undefined_IsRejected()
    {
        // Arrange — no ApplicationScopes row at all.
        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("manage:notes"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Single(result.Rejected);
        Assert.Equal("undefined scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task PlainScope_DefinedForOtherClient_IsRejected()
    {
        // Arrange — defined, but owned by a different client.
        DefineScope("manage:notes", clientId: "other-app", isAdminApproved: true);
        AssignScope(_user.Id, "manage:notes");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("manage:notes"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("undefined scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task PlainScope_NotInClientAllowedScopes_IsRejected()
    {
        // Arrange — defined and assigned, but not on this client's allowlist.
        DefineScope("manage:notes", isAdminApproved: true);
        AssignScope(_user.Id, "manage:notes");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("openid"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("scope is not in the client's AllowedScopes", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task PlainScope_UnassignedAndNotAdminApproved_IsRejected()
    {
        // Arrange
        DefineScope("manage:notes");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("manage:notes"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("user is not assigned this scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task PlainScope_AdminUserWithoutAssignmentOrApproval_IsRejected()
    {
        // Arrange — the legacy plain-scope branch has no admin bypass (only the
        // cross-app branch does); the policy preserves that.
        DefineScope("manage:notes");
        var admin = new User { Id = "admin-1", Name = "Root", Email = "root@example.com", Roles = ["admin"] };

        // Act
        var result = await _sut.ValidateScopesAsync(
            admin, ClientAllowing("manage:notes"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("user is not assigned this scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task PlainScope_ClientCredentialsFlow_ClientOnlyAndAllowlisted_IsGranted()
    {
        // Arrange — machine-to-machine: client-only definitions are the grantable set.
        DefineScope("svc:internal", isClientOnly: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("svc:internal"), ["svc:internal"], ScopeFlow.ClientCredentials);

        // Assert
        Assert.Equal(["svc:internal"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task PlainScope_ClientCredentialsFlow_NonClientOnly_IsRejected()
    {
        // Arrange
        DefineScope("manage:notes", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("manage:notes"), ["manage:notes"], ScopeFlow.ClientCredentials);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("scope is not a client-only scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task PlainScope_UserFlowWithoutUser_IsRejected()
    {
        // Arrange
        DefineScope("manage:notes", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("manage:notes"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("user flow requires a user", result.Rejected[0].Reason);
    }
}

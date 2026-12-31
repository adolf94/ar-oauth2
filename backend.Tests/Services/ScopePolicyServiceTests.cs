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

    private void DefineTrust(string scopeName, string targetClientId = "notesapp", bool isApproved = true, string requestingClientId = "trillium")
    {
        _db.CrossAppTrusts.Add(new CrossAppTrust
        {
            RequestingClientId = requestingClientId,
            TargetClientId = targetClientId,
            ScopeName = scopeName,
            IsApproved = isApproved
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
    public async Task PlainScope_NotInClientAllowedScopes_IsGrantedViaDefinition()
    {
        // Arrange — T8 simplification: a definition on the requesting client
        // is the opt-in; AllowedScopes no longer gates plain/self scopes.
        DefineScope("manage:notes", isAdminApproved: true);
        AssignScope(_user.Id, "manage:notes");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("openid"), ["manage:notes"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["manage:notes"], result.Granted);
        Assert.Empty(result.Rejected);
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

    // ── T3: self-referencing api://<self>/<name> scopes ────────────────────
    // Regression context: TokenService.GenerateAccessToken previously granted
    // these unconditionally (the `continue` bypass). The policy must apply
    // the same definition/allowlist/assignment gates as plain scopes.

    [Fact]
    public async Task SelfRefScope_AssignedBareNameAndAllowlisted_IsGranted()
    {
        // Arrange — assignment stored under the bare scope name.
        DefineScope("user");
        AssignScope(_user.Id, "user");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://trillium/user"), ["api://trillium/user"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://trillium/user"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task SelfRefScope_AssignedFullNameAndAllowlisted_IsGranted()
    {
        // Arrange — assignment stored under the full api:// form (verbatim admin input).
        DefineScope("user");
        AssignScope(_user.Id, "api://trillium/user");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://trillium/user"), ["api://trillium/user"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://trillium/user"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task SelfRefScope_AdminApproved_IsGrantedWithoutAssignment()
    {
        // Arrange
        DefineScope("user", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://trillium/user"), ["api://trillium/user"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://trillium/user"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task SelfRefScope_UnassignedAndNotAdminApproved_IsRejected()
    {
        // Arrange — this is the old bypass case: previously granted unconditionally.
        DefineScope("user");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://trillium/user"), ["api://trillium/user"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("user is not assigned this scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task SelfRefScope_Undefined_IsRejected()
    {
        // Arrange — no ApplicationScopes row for "garbage" (the old bypass minted it).
        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://trillium/garbage"), ["api://trillium/garbage"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("undefined scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task SelfRefScope_NotAllowlisted_IsGrantedViaDefinition()
    {
        // Arrange — T8 simplification (same as plain): definition on the
        // requesting client is the opt-in, full form need not be allowlisted.
        DefineScope("user", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("user"), ["api://trillium/user"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://trillium/user"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task SelfRefScope_ClientOnly_IsRejectedInUserFlow()
    {
        // Arrange
        DefineScope("svc", isClientOnly: true);
        AssignScope(_user.Id, "svc");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://trillium/svc"), ["api://trillium/svc"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("client-only scope cannot be granted in a user flow", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task SelfRefScope_ClientCredentials_ClientOnlyAndAllowlisted_IsGranted()
    {
        // Arrange — machine flow: own client-only scopes in api:// form are the
        // set GenerateClientAccessToken grants today.
        DefineScope("svc", isClientOnly: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("api://trillium/svc"), ["api://trillium/svc"], ScopeFlow.ClientCredentials);

        // Assert
        Assert.Equal(["api://trillium/svc"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task SelfRefScope_ClientCredentials_NonClientOnly_IsRejected()
    {
        // Arrange
        DefineScope("user", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("api://trillium/user"), ["api://trillium/user"], ScopeFlow.ClientCredentials);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("scope is not a client-only scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task SelfRefScope_UserFlowWithoutUser_IsRejected()
    {
        // Arrange
        DefineScope("user", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("api://trillium/user"), ["api://trillium/user"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("user flow requires a user", result.Rejected[0].Reason);
    }

    [Theory]
    [InlineData("api://")]
    [InlineData("api://trillium")]
    [InlineData("api:///user")]
    [InlineData("api://trillium/")]
    public async Task ApiScope_Malformed_IsRejected(string scope)
    {
        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing(scope), [scope], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("malformed api:// scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task IsScopeAuthorizedAsync_SelfRefScope_DelegatesToPolicy()
    {
        // Arrange — TokenService must agree with the policy on self-referencing
        // scopes (previously: policy-less false here, unconditional true at
        // issuance). Assigned → true.
        DefineScope("user");
        AssignScope(_user.Id, "user");
        var tokenService = new TokenService(
            _db, null!, null!, null!, NullLogger<TokenService>.Instance, _sut);

        // Act
        var authorized = await tokenService.IsScopeAuthorizedAsync(
            _user, ClientAllowing("api://trillium/user"), "api://trillium/user");

        // Assert
        Assert.True(authorized);
    }

    [Fact]
    public async Task IsScopeAuthorizedAsync_SelfRefScope_Unassigned_IsFalse()
    {
        // Arrange
        DefineScope("user");
        var tokenService = new TokenService(
            _db, null!, null!, null!, NullLogger<TokenService>.Instance, _sut);

        // Act
        var authorized = await tokenService.IsScopeAuthorizedAsync(
            _user, ClientAllowing("api://trillium/user"), "api://trillium/user");

        // Assert
        Assert.False(authorized);
    }

    // ── T4: cross-app api://<other-client>/<name> scopes ───────────────────
    // Ported from the trust + assignment checks in GenerateAccessToken and
    // IsScopeAuthorizedAsync, plus Plan 2 hardening: the target definition
    // must exist and the full api:// form must be on the requesting client's
    // AllowedScopes.

    [Fact]
    public async Task CrossScope_TrustedAssignedAllowlisted_IsGranted()
    {
        // Arrange
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://notesapp/read"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task CrossScope_AssignmentStoredAsFullForm_IsGranted()
    {
        // Arrange
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "api://notesapp/read", clientId: "notesapp");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://notesapp/read"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task CrossScope_TrustedClientOnlyTargetScope_IsGrantedWithoutAssignment()
    {
        // Arrange — legacy cross-app semantics preserved: a client-only target
        // scope is grantable to trusted requesting-client users.
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp", isClientOnly: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://notesapp/read"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task CrossScope_TrustedAdminUser_IsGrantedWithoutAssignment()
    {
        // Arrange — global admin bypass, preserved from the legacy branch.
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp");
        var admin = new User { Id = "admin-1", Name = "Root", Email = "root@example.com", Roles = ["admin"] };

        // Act
        var result = await _sut.ValidateScopesAsync(
            admin, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://notesapp/read"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task CrossScope_NoTrust_IsRejected()
    {
        // Arrange — definition exists and user is assigned, but no trust row.
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("no approved trust for this scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task CrossScope_UnapprovedTrust_IsRejected()
    {
        // Arrange
        DefineTrust("read", isApproved: false);
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("no approved trust for this scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task CrossScope_TrustForDifferentScopeName_IsRejected()
    {
        // Arrange — trust exists, but for "write", not "read".
        DefineTrust("write");
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("no approved trust for this scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task CrossScope_TrustedButUndefinedTargetScope_IsRejected()
    {
        // Arrange — trust row exists, but no ApplicationScopes definition on target.
        DefineTrust("read");
        AssignScope(_user.Id, "read", clientId: "notesapp");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("undefined scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task CrossScope_NotAllowlisted_IsGrantedViaTrust()
    {
        // Arrange — decision revised at T8: cross-app scopes are gated by the
        // approved trust, not by duplicating the full form in AllowedScopes.
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("openid"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://notesapp/read"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task CrossScope_Unassigned_IsRejected()
    {
        // Arrange
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp");

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("user is not assigned this scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task CrossScope_TargetAdminApprovedButUnassigned_IsGrantedWithoutAssignment()
    {
        // Arrange — an admin-approved target definition grants every user of
        // a trusting client in a user flow, without a per-user assignment
        // (same trigger as plain/self scopes).
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            _user, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Equal(["api://notesapp/read"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task CrossScope_ClientCredentials_TrustedClientOnlyTarget_IsGranted()
    {
        // Arrange — mirrors GenerateClientAccessToken's cross-app grantable set.
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp", isClientOnly: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.ClientCredentials);

        // Assert
        Assert.Equal(["api://notesapp/read"], result.Granted);
        Assert.Empty(result.Rejected);
    }

    [Fact]
    public async Task CrossScope_ClientCredentials_TrustedNonClientOnlyTarget_IsRejected()
    {
        // Arrange — IsAdminApproved grants cross-app scopes in user flows
        // only; client credentials still requires IsClientOnly.
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp", isAdminApproved: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.ClientCredentials);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("scope is not a client-only scope", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task CrossScope_UserFlowWithoutUser_IsRejected()
    {
        // Arrange
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp", isClientOnly: true);

        // Act
        var result = await _sut.ValidateScopesAsync(
            user: null, ClientAllowing("api://notesapp/read"), ["api://notesapp/read"], ScopeFlow.UserAuthCode);

        // Assert
        Assert.Empty(result.Granted);
        Assert.Equal("user flow requires a user", result.Rejected[0].Reason);
    }

    [Fact]
    public async Task IsScopeAuthorizedAsync_CrossScope_DelegatesToPolicy()
    {
        // Arrange
        DefineTrust("read");
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");
        var tokenService = new TokenService(
            _db, null!, null!, null!, NullLogger<TokenService>.Instance, _sut);

        // Act
        var authorized = await tokenService.IsScopeAuthorizedAsync(
            _user, ClientAllowing("api://notesapp/read"), "api://notesapp/read");

        // Assert
        Assert.True(authorized);
    }

    [Fact]
    public async Task IsScopeAuthorizedAsync_CrossScope_NoTrust_IsFalse()
    {
        // Arrange
        DefineScope("read", clientId: "notesapp");
        AssignScope(_user.Id, "read", clientId: "notesapp");
        var tokenService = new TokenService(
            _db, null!, null!, null!, NullLogger<TokenService>.Instance, _sut);

        // Act
        var authorized = await tokenService.IsScopeAuthorizedAsync(
            _user, ClientAllowing("api://notesapp/read"), "api://notesapp/read");

        // Assert
        Assert.False(authorized);
    }

    [Fact]
    public async Task IsScopeAuthorizedAsync_PlainClientOnlyScope_IsFalse()
    {
        // Arrange — pins the convergence change: the legacy inline branch
        // granted client-only plain scopes (bypass); the policy rejects them
        // in user flows.
        DefineScope("svc:internal", isClientOnly: true);
        AssignScope(_user.Id, "svc:internal");
        var tokenService = new TokenService(
            _db, null!, null!, null!, NullLogger<TokenService>.Instance, _sut);

        // Act
        var authorized = await tokenService.IsScopeAuthorizedAsync(
            _user, ClientAllowing("svc:internal"), "svc:internal");

        // Assert
        Assert.False(authorized);
    }
}

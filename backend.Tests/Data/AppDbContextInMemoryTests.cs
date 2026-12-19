using System;
using System.Threading.Tasks;
using backend.Data;
using backend.Tests.Data;
using backend.Models;
using Microsoft.EntityFrameworkCore;

namespace backend.Tests;

/// <summary>
/// T1 fail-fast probe (docs/plans/ar-auth-scope-work/02 + tasks/todo.md):
/// AppDbContext's OnModelCreating uses Cosmos-only APIs (ToContainer,
/// HasPartitionKey). Confirm the EF InMemory provider tolerates the model so
/// ScopePolicy tasks (T2+) can use seeded in-memory contexts. If this fails,
/// fall back to the Cosmos emulator instead.
/// </summary>
public class AppDbContextInMemoryTests
{
    [Fact]
    public async Task Context_InitializesOnInMemoryProvider_AndPersistsEntities()
    {
        // Arrange
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase($"probe-{Guid.NewGuid()}")
            .Options;

        await using var db = new TestAppDbContext(options);
        await db.Database.EnsureCreatedAsync();

        var client = new Client { ClientId = "trillium" };
        db.Clients.Add(client);

        // Act
        await db.SaveChangesAsync();

        // Assert
        var saved = await db.Clients.SingleAsync(c => c.ClientId == "trillium");
        Assert.Equal("trillium", saved.ClientId);
    }
}

using backend.Data;
using Microsoft.EntityFrameworkCore;

namespace backend.Tests.Data;

/// <summary>
/// Test-only context for EF InMemory: the production model is Cosmos-shaped
/// (embedded collections like User.ExternalIdentities / Client.ClientSecrets
/// are documents there, not entities). InMemory needs them ignored or model
/// validation rejects the model. Queries under test hit the real DbSets;
/// do not use this for anything exercising Cosmos partition semantics.
/// </summary>
public sealed class TestAppDbContext(DbContextOptions<AppDbContext> options)
    : AppDbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        // Embedded document collections in Cosmos — not entities there, and
        // irrelevant to scope-policy queries. Ignore for the InMemory model.
        modelBuilder.Entity<backend.Models.User>().Ignore(u => u.ExternalIdentities);
        modelBuilder.Entity<backend.Models.Client>().Ignore(c => c.ClientSecrets);
    }
}

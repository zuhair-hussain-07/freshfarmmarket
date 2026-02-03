using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using FreshFarmMarket.Models;

namespace FreshFarmMarket.Data;

public class ApplicationDbContext : IdentityDbContext<ApplicationUser>
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options)
    {
    }

    public DbSet<UserProfile> UserProfiles { get; set; } = null!;
    public DbSet<AuditLog> AuditLogs { get; set; } = null!;
    public DbSet<TwoFactorSession> TwoFactorSessions { get; set; } = null!;
    public DbSet<PasswordHistory> PasswordHistories { get; set; } = null!;

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        // Configure 1:1 relationship between ApplicationUser and UserProfile
        builder.Entity<UserProfile>()
            .HasOne(up => up.User)
            .WithOne(u => u.UserProfile)
            .HasForeignKey<UserProfile>(up => up.UserId)
            .OnDelete(DeleteBehavior.Cascade);

        // Ensure UserId is unique (1:1)
        builder.Entity<UserProfile>()
            .HasIndex(up => up.UserId)
            .IsUnique();

        // AuditLog configuration
        builder.Entity<AuditLog>()
            .HasOne(a => a.User)
            .WithMany()
            .HasForeignKey(a => a.UserId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.Entity<AuditLog>()
            .HasIndex(a => a.UserId);

        builder.Entity<AuditLog>()
            .HasIndex(a => a.Timestamp);

        // TwoFactorSession configuration
        builder.Entity<TwoFactorSession>()
            .HasOne(t => t.User)
            .WithMany()
            .HasForeignKey(t => t.UserId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.Entity<TwoFactorSession>()
            .HasIndex(t => t.SessionId);

        builder.Entity<TwoFactorSession>()
            .HasIndex(t => new { t.UserId, t.SessionId });

        // PasswordHistory configuration
        builder.Entity<PasswordHistory>()
            .HasOne(p => p.User)
            .WithMany()
            .HasForeignKey(p => p.UserId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.Entity<PasswordHistory>()
            .HasIndex(p => p.UserId);

        builder.Entity<PasswordHistory>()
            .HasIndex(p => new { p.UserId, p.CreatedAt });
    }
}


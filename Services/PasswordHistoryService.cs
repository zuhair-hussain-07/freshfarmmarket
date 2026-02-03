using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using FreshFarmMarket.Data;
using FreshFarmMarket.Models;

namespace FreshFarmMarket.Services;

/// <summary>
/// Service for managing password history and enforcing password policies
/// </summary>
public interface IPasswordHistoryService
{
    /// <summary>
    /// Check if a password has been used recently (within history count)
    /// </summary>
    Task<bool> IsPasswordInHistoryAsync(string userId, string newPassword);
    
    /// <summary>
    /// Add a password to the user's history
    /// </summary>
    Task AddToHistoryAsync(string userId, string passwordHash);
    
    /// <summary>
    /// Check if the user can change their password based on minimum age policy
    /// </summary>
    Task<(bool CanChange, TimeSpan? RemainingTime)> CanChangePasswordAsync(ApplicationUser user);
    
    /// <summary>
    /// Check if the user's password has expired based on maximum age policy
    /// </summary>
    Task<bool> IsPasswordExpiredAsync(ApplicationUser user);
    
    /// <summary>
    /// Get the password policy settings
    /// </summary>
    PasswordPolicySettings GetPolicySettings();
}

/// <summary>
/// Password policy settings from configuration
/// </summary>
public class PasswordPolicySettings
{
    /// <summary>
    /// Number of previous passwords to check for reuse (default: 2)
    /// </summary>
    public int HistoryCount { get; set; } = 2;
    
    /// <summary>
    /// Minimum time before password can be changed again (hours)
    /// </summary>
    public int MinimumAgeHours { get; set; } = 24;
    
    /// <summary>
    /// Maximum password age before forced change (days)
    /// </summary>
    public int MaximumAgeDays { get; set; } = 90;
    
    /// <summary>
    /// How long password reset tokens are valid (hours)
    /// </summary>
    public int ResetTokenExpirationHours { get; set; } = 1;
}

public class PasswordHistoryService : IPasswordHistoryService
{
    private readonly ApplicationDbContext _context;
    private readonly IPasswordHasher<ApplicationUser> _passwordHasher;
    private readonly IConfiguration _configuration;
    private readonly ILogger<PasswordHistoryService> _logger;
    private readonly PasswordPolicySettings _policySettings;

    public PasswordHistoryService(
        ApplicationDbContext context,
        IPasswordHasher<ApplicationUser> passwordHasher,
        IConfiguration configuration,
        ILogger<PasswordHistoryService> logger)
    {
        _context = context;
        _passwordHasher = passwordHasher;
        _configuration = configuration;
        _logger = logger;
        
        // Load policy settings from configuration
        _policySettings = new PasswordPolicySettings();
        configuration.GetSection("PasswordPolicy").Bind(_policySettings);
    }

    public PasswordPolicySettings GetPolicySettings() => _policySettings;

    public async Task<bool> IsPasswordInHistoryAsync(string userId, string newPassword)
    {
        // Get the most recent N passwords for this user
        var recentPasswords = await _context.PasswordHistories
            .Where(p => p.UserId == userId)
            .OrderByDescending(p => p.CreatedAt)
            .Take(_policySettings.HistoryCount)
            .ToListAsync();

        // Check if the new password matches any of the recent passwords
        var dummyUser = new ApplicationUser { Id = userId };
        foreach (var history in recentPasswords)
        {
            var result = _passwordHasher.VerifyHashedPassword(
                dummyUser, 
                history.PasswordHash, 
                newPassword);

            if (result != PasswordVerificationResult.Failed)
            {
                _logger.LogWarning("User {UserId} attempted to reuse a recent password", userId);
                return true; // Password is in history
            }
        }

        return false; // Password is not in history
    }

    public async Task AddToHistoryAsync(string userId, string passwordHash)
    {
        var historyEntry = new PasswordHistory
        {
            UserId = userId,
            PasswordHash = passwordHash,
            CreatedAt = DateTime.UtcNow
        };

        _context.PasswordHistories.Add(historyEntry);
        await _context.SaveChangesAsync();

        // Clean up old history entries (keep only HistoryCount + 1 for safety)
        var oldEntries = await _context.PasswordHistories
            .Where(p => p.UserId == userId)
            .OrderByDescending(p => p.CreatedAt)
            .Skip(_policySettings.HistoryCount + 1)
            .ToListAsync();

        if (oldEntries.Any())
        {
            _context.PasswordHistories.RemoveRange(oldEntries);
            await _context.SaveChangesAsync();
        }

        _logger.LogInformation("Added password to history for user {UserId}", userId);
    }

    public Task<(bool CanChange, TimeSpan? RemainingTime)> CanChangePasswordAsync(ApplicationUser user)
    {
        // If user has never changed password or PasswordChangedAt is null, they can change
        if (user.PasswordChangedAt == null)
        {
            return Task.FromResult((true, (TimeSpan?)null));
        }

        var minimumAge = TimeSpan.FromHours(_policySettings.MinimumAgeHours);
        var timeSinceLastChange = DateTime.UtcNow - user.PasswordChangedAt.Value;

        if (timeSinceLastChange >= minimumAge)
        {
            return Task.FromResult((true, (TimeSpan?)null));
        }

        var remainingTime = minimumAge - timeSinceLastChange;
        return Task.FromResult((false, (TimeSpan?)remainingTime));
    }

    public Task<bool> IsPasswordExpiredAsync(ApplicationUser user)
    {
        // If user has never set a password change date, consider it expired
        // (forces them to change on first real login after migration)
        if (user.PasswordChangedAt == null)
        {
            // For new users, set the date to creation time to give them full max age
            return Task.FromResult(false);
        }

        var maximumAge = TimeSpan.FromDays(_policySettings.MaximumAgeDays);
        var timeSinceLastChange = DateTime.UtcNow - user.PasswordChangedAt.Value;

        return Task.FromResult(timeSinceLastChange > maximumAge);
    }
}

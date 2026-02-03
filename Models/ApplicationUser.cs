using Microsoft.AspNetCore.Identity;

namespace FreshFarmMarket.Models;

/// <summary>
/// Extended Identity user - kept minimal, profile data stored in UserProfile
/// </summary>
public class ApplicationUser : IdentityUser
{
    // Navigation property to UserProfile (1:1 relationship)
    public UserProfile? UserProfile { get; set; }
    
    // Timestamps for security auditing
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? LastLoginAt { get; set; }
    public DateTime? PasswordChangedAt { get; set; }
    
    // Session token for concurrent login detection
    // When a new login occurs, this token is updated and stored in the user's cookie
    // If the cookie token doesn't match, the session is invalid (logged in elsewhere)
    public string? CurrentSessionToken { get; set; }
}

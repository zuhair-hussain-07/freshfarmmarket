using System.ComponentModel.DataAnnotations;

namespace FreshFarmMarket.Models;

/// <summary>
/// Stores password history for preventing password reuse
/// </summary>
public class PasswordHistory
{
    public int Id { get; set; }

    [Required]
    public string UserId { get; set; } = null!;

    /// <summary>
    /// The hashed password (using ASP.NET Identity password hasher)
    /// </summary>
    [Required]
    public string PasswordHash { get; set; } = null!;

    /// <summary>
    /// When this password was set
    /// </summary>
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    // Navigation property
    public ApplicationUser? User { get; set; }
}

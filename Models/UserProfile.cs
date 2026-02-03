using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace FreshFarmMarket.Models;

/// <summary>
/// User profile data - linked 1:1 with ApplicationUser
/// Contains Fresh Farm Market specific fields
/// </summary>
public class UserProfile
{
    [Key]
    public int Id { get; set; }
    
    // Foreign key to ApplicationUser (1:1)
    [Required]
    public string UserId { get; set; } = string.Empty;
    
    [ForeignKey(nameof(UserId))]
    public ApplicationUser? User { get; set; }
    
    [Required]
    [StringLength(100)]
    public string FullName { get; set; } = string.Empty;
    
    [Required]
    [StringLength(20)]
    public string Gender { get; set; } = string.Empty;
    
    [Required]
    [StringLength(20)]
    public string MobileNumber { get; set; } = string.Empty;
    
    [Required]
    [StringLength(500)]
    public string DeliveryAddress { get; set; } = string.Empty;
    
    // AboutMe allows special characters - stored as-is, encoded on output
    [StringLength(2000)]
    public string? AboutMe { get; set; }
    
    // Path to uploaded photo (stored in wwwroot/uploads/photos)
    [StringLength(255)]
    public string? PhotoPath { get; set; }
    
    // Credit card encrypted at rest (reversible encryption)
    [StringLength(500)]
    public string? CreditCardEncrypted { get; set; }
    
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? UpdatedAt { get; set; }
}

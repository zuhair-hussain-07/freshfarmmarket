using System.ComponentModel.DataAnnotations;

namespace FreshFarmMarket.Models;

/// <summary>
/// Stores 2FA OTP codes with expiration and rate limiting
/// </summary>
public class TwoFactorSession
{
    [Key]
    public int Id { get; set; }

    [Required]
    public string UserId { get; set; } = string.Empty;

    [Required]
    [MaxLength(6)]
    public string OtpCode { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public DateTime ExpiresAt { get; set; }

    public bool IsUsed { get; set; } = false;

    public int AttemptCount { get; set; } = 0;

    // For rate limiting resends
    public int ResendCount { get; set; } = 0;
    
    public DateTime? LastResendAt { get; set; }

    // Session identifier for tracking
    [Required]
    [MaxLength(100)]
    public string SessionId { get; set; } = string.Empty;

    // Navigation property
    public virtual ApplicationUser? User { get; set; }

    // Check if OTP is expired
    public bool IsExpired => DateTime.UtcNow > ExpiresAt;

    // Check if too many attempts (max 3)
    public bool IsTooManyAttempts => AttemptCount >= 3;

    // Check if can resend (max 3 resends, with 60 second cooldown)
    public bool CanResend => ResendCount < 3 && 
        (LastResendAt == null || DateTime.UtcNow > LastResendAt.Value.AddSeconds(60));
}

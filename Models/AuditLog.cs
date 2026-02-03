using System.ComponentModel.DataAnnotations;

namespace FreshFarmMarket.Models;

public class AuditLog
{
    [Key]
    public int Id { get; set; }

    [Required]
    public string UserId { get; set; } = string.Empty;

    [Required]
    [MaxLength(100)]
    public string Action { get; set; } = string.Empty;

    [MaxLength(500)]
    public string? Details { get; set; }

    [MaxLength(45)] // IPv6 max length
    public string? IpAddress { get; set; }

    [MaxLength(500)]
    public string? UserAgent { get; set; }

    public bool Success { get; set; }

    public DateTime Timestamp { get; set; } = DateTime.UtcNow;

    // Navigation property
    public virtual ApplicationUser? User { get; set; }
}

// Audit action types for consistency
public static class AuditActions
{
    public const string Login = "Login";
    public const string LoginFailed = "LoginFailed";
    public const string Logout = "Logout";
    public const string Register = "Register";
    public const string TwoFactorSent = "2FA_OTP_Sent";
    public const string TwoFactorSuccess = "2FA_Success";
    public const string TwoFactorFailed = "2FA_Failed";
    public const string TwoFactorResend = "2FA_Resend";
    public const string PasswordChanged = "PasswordChanged";
    public const string PasswordResetRequested = "PasswordResetRequested";
    public const string PasswordReset = "PasswordReset";
    public const string AccountLocked = "AccountLocked";
    public const string AccountUnlocked = "AccountUnlocked";
    public const string ProfileUpdated = "ProfileUpdated";
}

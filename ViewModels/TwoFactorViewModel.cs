using System.ComponentModel.DataAnnotations;

namespace FreshFarmMarket.ViewModels;

public class TwoFactorViewModel
{
    public string? Email { get; set; }

    [Required(ErrorMessage = "Verification code is required")]
    [StringLength(6, MinimumLength = 6, ErrorMessage = "Code must be 6 digits")]
    [RegularExpression(@"^\d{6}$", ErrorMessage = "Code must be 6 digits")]
    [Display(Name = "Verification Code")]
    public string OtpCode { get; set; } = string.Empty;

    public bool RememberMe { get; set; }

    public string? ReturnUrl { get; set; }

    // For displaying remaining time
    public int? RemainingSeconds { get; set; }

    // For rate limiting display
    public bool CanResend { get; set; } = true;
    public int ResendCooldownSeconds { get; set; } = 0;
    public int ResendsRemaining { get; set; } = 3;
}

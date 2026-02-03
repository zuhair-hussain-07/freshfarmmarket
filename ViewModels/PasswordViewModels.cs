using System.ComponentModel.DataAnnotations;

namespace FreshFarmMarket.ViewModels;

/// <summary>
/// ViewModel for authenticated password change
/// </summary>
public class ChangePasswordViewModel
{
    [Required(ErrorMessage = "Current password is required")]
    [DataType(DataType.Password)]
    [Display(Name = "Current Password")]
    public string CurrentPassword { get; set; } = null!;

    [Required(ErrorMessage = "New password is required")]
    [StringLength(100, ErrorMessage = "Password must be between {2} and {1} characters", MinimumLength = 12)]
    [DataType(DataType.Password)]
    [Display(Name = "New Password")]
    [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\da-zA-Z]).{12,}$",
        ErrorMessage = "Password must contain at least one uppercase, one lowercase, one digit, and one special character")]
    public string NewPassword { get; set; } = null!;

    [Required(ErrorMessage = "Please confirm your new password")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirm New Password")]
    [Compare("NewPassword", ErrorMessage = "Passwords do not match")]
    public string ConfirmPassword { get; set; } = null!;
}

/// <summary>
/// ViewModel for forgot password request (email submission)
/// </summary>
public class ForgotPasswordViewModel
{
    [Required(ErrorMessage = "Email address is required")]
    [EmailAddress(ErrorMessage = "Please enter a valid email address")]
    [Display(Name = "Email Address")]
    public string Email { get; set; } = null!;

    /// <summary>
    /// reCAPTCHA token for bot protection
    /// </summary>
    public string? RecaptchaToken { get; set; }
}

/// <summary>
/// ViewModel for password reset (with token)
/// </summary>
public class ResetPasswordViewModel
{
    [Required]
    public string Email { get; set; } = null!;

    [Required]
    public string Token { get; set; } = null!;

    [Required(ErrorMessage = "New password is required")]
    [StringLength(100, ErrorMessage = "Password must be between {2} and {1} characters", MinimumLength = 12)]
    [DataType(DataType.Password)]
    [Display(Name = "New Password")]
    [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\da-zA-Z]).{12,}$",
        ErrorMessage = "Password must contain at least one uppercase, one lowercase, one digit, and one special character")]
    public string Password { get; set; } = null!;

    [Required(ErrorMessage = "Please confirm your password")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirm Password")]
    [Compare("Password", ErrorMessage = "Passwords do not match")]
    public string ConfirmPassword { get; set; } = null!;
}

/// <summary>
/// ViewModel for forced password change (password expired)
/// </summary>
public class ForceChangePasswordViewModel
{
    [Required(ErrorMessage = "Current password is required")]
    [DataType(DataType.Password)]
    [Display(Name = "Current Password")]
    public string CurrentPassword { get; set; } = null!;

    [Required(ErrorMessage = "New password is required")]
    [StringLength(100, ErrorMessage = "Password must be between {2} and {1} characters", MinimumLength = 12)]
    [DataType(DataType.Password)]
    [Display(Name = "New Password")]
    [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\da-zA-Z]).{12,}$",
        ErrorMessage = "Password must contain at least one uppercase, one lowercase, one digit, and one special character")]
    public string NewPassword { get; set; } = null!;

    [Required(ErrorMessage = "Please confirm your new password")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirm New Password")]
    [Compare("NewPassword", ErrorMessage = "Passwords do not match")]
    public string ConfirmPassword { get; set; } = null!;

    /// <summary>
    /// Return URL after successful password change
    /// </summary>
    public string? ReturnUrl { get; set; }

    /// <summary>
    /// Message explaining why the password change is required
    /// </summary>
    public string? Message { get; set; }
}

/// <summary>
/// Result message for password operations
/// </summary>
public class PasswordOperationResult
{
    public bool Success { get; set; }
    public string? Message { get; set; }
    public List<string> Errors { get; set; } = new();
}

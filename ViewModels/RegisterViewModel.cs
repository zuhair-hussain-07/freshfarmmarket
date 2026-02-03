using System.ComponentModel.DataAnnotations;

namespace FreshFarmMarket.ViewModels;

/// <summary>
/// ViewModel for user registration - never bind entity directly
/// </summary>
public class RegisterViewModel
{
    [Required(ErrorMessage = "Full Name is required")]
    [StringLength(100, MinimumLength = 2, ErrorMessage = "Full Name must be between 2 and 100 characters")]
    [Display(Name = "Full Name")]
    public string FullName { get; set; } = string.Empty;

    [Required(ErrorMessage = "Email is required")]
    [EmailAddress(ErrorMessage = "Invalid email format")]
    [Display(Name = "Email Address")]
    public string Email { get; set; } = string.Empty;

    [Required(ErrorMessage = "Password is required")]
    [StringLength(100, MinimumLength = 12, ErrorMessage = "Password must be at least 12 characters")]
    [DataType(DataType.Password)]
    [Display(Name = "Password")]
    [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\da-zA-Z]).{12,}$",
        ErrorMessage = "Password must contain at least one uppercase, one lowercase, one digit, and one special character")]
    public string Password { get; set; } = string.Empty;

    [Required(ErrorMessage = "Confirm Password is required")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirm Password")]
    [Compare("Password", ErrorMessage = "Passwords do not match")]
    public string ConfirmPassword { get; set; } = string.Empty;

    [Required(ErrorMessage = "Credit Card Number is required")]
    [CreditCard(ErrorMessage = "Invalid credit card number")]
    [Display(Name = "Credit Card Number")]
    public string CreditCardNumber { get; set; } = string.Empty;

    [Required(ErrorMessage = "Gender is required")]
    [Display(Name = "Gender")]
    public string Gender { get; set; } = string.Empty;

    [Required(ErrorMessage = "Mobile Number is required")]
    [Phone(ErrorMessage = "Invalid phone number")]
    [RegularExpression(@"^[689]\d{7}$", ErrorMessage = "Mobile number must be 8 digits starting with 6, 8, or 9")]
    [Display(Name = "Mobile Number")]
    public string MobileNumber { get; set; } = string.Empty;

    [Required(ErrorMessage = "Delivery Address is required")]
    [StringLength(500, MinimumLength = 10, ErrorMessage = "Delivery Address must be between 10 and 500 characters")]
    [Display(Name = "Delivery Address")]
    public string DeliveryAddress { get; set; } = string.Empty;

    [StringLength(2000, ErrorMessage = "About Me cannot exceed 2000 characters")]
    [Display(Name = "About Me")]
    public string? AboutMe { get; set; }

    [Required(ErrorMessage = "Photo is required")]
    [Display(Name = "Profile Photo (JPG only)")]
    public IFormFile? Photo { get; set; }
}

namespace FreshFarmMarket.ViewModels;

/// <summary>
/// ViewModel for displaying user profile information
/// Credit card is displayed masked for security
/// </summary>
public class UserProfileViewModel
{
    public string FullName { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Gender { get; set; } = string.Empty;
    public string MobileNumber { get; set; } = string.Empty;
    public string DeliveryAddress { get; set; } = string.Empty;
    public string? AboutMe { get; set; }
    
    /// <summary>
    /// URL to the photo served via FileController (e.g., /File/Photo/{id})
    /// </summary>
    public string? PhotoUrl { get; set; }
    
    /// <summary>
    /// Masked credit card display (e.g., **** **** **** 1234)
    /// </summary>
    public string CreditCardMasked { get; set; } = string.Empty;
    
    /// <summary>
    /// Full credit card number (for toggle display - encrypted at rest)
    /// Format: 1234 5678 9012 3456
    /// </summary>
    public string CreditCardFull { get; set; } = string.Empty;
    
    public DateTime MemberSince { get; set; }
    public DateTime? LastLogin { get; set; }

    /// <summary>
    /// Generates secure photo URL from file ID
    /// </summary>
    public static string? GetPhotoUrl(string? fileId)
    {
        if (string.IsNullOrEmpty(fileId))
            return null;
            
        return $"/File/Photo/{fileId}";
    }

    /// <summary>
    /// Masks a credit card number showing only last 4 digits
    /// </summary>
    public static string MaskCreditCard(string? cardNumber)
    {
        if (string.IsNullOrEmpty(cardNumber))
            return "Not available";

        // Remove any spaces or dashes
        var cleanNumber = cardNumber.Replace(" ", "").Replace("-", "");
        
        if (cleanNumber.Length < 4)
            return "****";

        // Get last 4 digits
        var lastFour = cleanNumber[^4..];
        
        // Format as **** **** **** 1234
        return $"**** **** **** {lastFour}";
    }
    
    /// <summary>
    /// Formats credit card number with spaces for readability
    /// </summary>
    public static string FormatCreditCard(string? cardNumber)
    {
        if (string.IsNullOrEmpty(cardNumber))
            return "Not available";

        // Remove any existing spaces or dashes
        var cleanNumber = cardNumber.Replace(" ", "").Replace("-", "");
        
        if (cleanNumber.Length < 4)
            return cleanNumber;

        // Format as 1234 5678 9012 3456
        var formatted = "";
        for (int i = 0; i < cleanNumber.Length; i++)
        {
            if (i > 0 && i % 4 == 0)
                formatted += " ";
            formatted += cleanNumber[i];
        }
        
        return formatted;
    }
}

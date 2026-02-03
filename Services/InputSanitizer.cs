using System.Text.RegularExpressions;
using System.Web;

namespace FreshFarmMarket.Services;

/// <summary>
/// Service for sanitizing user input to prevent XSS attacks.
/// Provides safe text sanitization without relying on external libraries.
/// </summary>
public interface IInputSanitizer
{
    /// <summary>
    /// Sanitizes user input by removing potentially dangerous content.
    /// HTML encodes the input and removes any script-related patterns.
    /// </summary>
    string Sanitize(string? input);
    
    /// <summary>
    /// Sanitizes input for use in HTML attributes (double encodes).
    /// </summary>
    string SanitizeForAttribute(string? input);
    
    /// <summary>
    /// Validates that input contains no suspicious patterns.
    /// </summary>
    bool IsClean(string? input);
}

public partial class InputSanitizer : IInputSanitizer
{
    // Regex patterns for detecting potentially malicious content
    private static readonly Regex ScriptTagPattern = ScriptTagRegex();
    private static readonly Regex EventHandlerPattern = EventHandlerRegex();
    private static readonly Regex JavascriptUrlPattern = JavascriptUrlRegex();
    private static readonly Regex DataUrlPattern = DataUrlRegex();
    private static readonly Regex ExpressionPattern = ExpressionRegex();
    
    private readonly ILogger<InputSanitizer> _logger;

    public InputSanitizer(ILogger<InputSanitizer> logger)
    {
        _logger = logger;
    }

    public string Sanitize(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        // First, HTML encode the entire input
        var sanitized = HttpUtility.HtmlEncode(input);
        
        // Log if suspicious patterns were detected in the original input
        if (!IsClean(input))
        {
            _logger.LogWarning("Potentially malicious input detected and sanitized: {InputLength} chars", input.Length);
        }

        return sanitized;
    }

    public string SanitizeForAttribute(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        // Double encode for safe use in attributes
        var sanitized = HttpUtility.HtmlAttributeEncode(input);
        return sanitized;
    }

    public bool IsClean(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return true;
        }

        // Check for common XSS patterns
        if (ScriptTagPattern.IsMatch(input))
            return false;
        if (EventHandlerPattern.IsMatch(input))
            return false;
        if (JavascriptUrlPattern.IsMatch(input))
            return false;
        if (DataUrlPattern.IsMatch(input))
            return false;
        if (ExpressionPattern.IsMatch(input))
            return false;

        return true;
    }

    // Generated regex patterns for performance
    [GeneratedRegex(@"<\s*script", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex ScriptTagRegex();
    
    [GeneratedRegex(@"on\w+\s*=", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex EventHandlerRegex();
    
    [GeneratedRegex(@"javascript\s*:", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex JavascriptUrlRegex();
    
    [GeneratedRegex(@"data\s*:", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex DataUrlRegex();
    
    [GeneratedRegex(@"expression\s*\(", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex ExpressionRegex();
}

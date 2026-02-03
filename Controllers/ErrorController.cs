using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using FreshFarmMarket.Models;

namespace FreshFarmMarket.Controllers;

/// <summary>
/// Handles all error responses with user-friendly pages.
/// Stack traces and sensitive details are NEVER exposed to users.
/// </summary>
[AllowAnonymous]
public class ErrorController : Controller
{
    private readonly ILogger<ErrorController> _logger;
    private readonly IWebHostEnvironment _environment;

    public ErrorController(ILogger<ErrorController> logger, IWebHostEnvironment environment)
    {
        _logger = logger;
        _environment = environment;
    }

    /// <summary>
    /// Handles HTTP status code errors (404, 403, etc.)
    /// </summary>
    [Route("Error/{statusCode:int}")]
    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult HttpStatusCodeHandler(int statusCode)
    {
        var requestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier;
        var model = ErrorViewModel.Create(statusCode, requestId);
        
        // Log the error with context - sanitize user input to prevent log injection
        var rawPath = HttpContext.Features.Get<IStatusCodeReExecuteFeature>()?.OriginalPath ?? "unknown";
        var path = SanitizeLogInput(rawPath);
        var method = HttpContext.Request.Method;
        var rawUser = User.Identity?.Name ?? "anonymous";
        var user = SanitizeLogInput(rawUser);
        
        switch (statusCode)
        {
            case 404:
                _logger.LogWarning(
                    "404 Not Found - Path: {Path}, Method: {Method}, User: {User}, RequestId: {RequestId}",
                    path, method, user, requestId);
                break;
            case 403:
                _logger.LogWarning(
                    "403 Forbidden - Path: {Path}, Method: {Method}, User: {User}, RequestId: {RequestId}",
                    path, method, user, requestId);
                break;
            case 401:
                _logger.LogInformation(
                    "401 Unauthorized - Path: {Path}, Method: {Method}, RequestId: {RequestId}",
                    path, method, requestId);
                break;
            default:
                _logger.LogWarning(
                    "HTTP {StatusCode} - Path: {Path}, Method: {Method}, User: {User}, RequestId: {RequestId}",
                    statusCode, path, method, user, requestId);
                break;
        }

        Response.StatusCode = statusCode;
        
        // Return appropriate view based on status code
        return statusCode switch
        {
            404 => View("NotFound", model),
            403 => View("Forbidden", model),
            401 => View("Unauthorized", model),
            _ => View("Error", model)
        };
    }

    /// <summary>
    /// Global exception handler - catches all unhandled exceptions.
    /// NEVER exposes stack traces or internal details to users.
    /// </summary>
    [Route("Error")]
    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error()
    {
        var requestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier;
        var exceptionFeature = HttpContext.Features.Get<IExceptionHandlerPathFeature>();
        
        if (exceptionFeature != null)
        {
            var exception = exceptionFeature.Error;
            // Sanitize user-controllable input to prevent log injection
            var path = SanitizeLogInput(exceptionFeature.Path);
            var user = SanitizeLogInput(User.Identity?.Name ?? "anonymous");
            var exceptionMessage = SanitizeLogInput(exception.Message);
            
            // Log FULL exception details internally (for developers)
            _logger.LogError(
                exception,
                "Unhandled exception - Path: {Path}, User: {User}, RequestId: {RequestId}, " +
                "ExceptionType: {ExceptionType}, Message: {Message}",
                path, user, requestId,
                exception.GetType().Name, exceptionMessage);
            
            // Log inner exceptions if present
            var innerException = exception.InnerException;
            while (innerException != null)
            {
                _logger.LogError(
                    "Inner Exception - Type: {ExceptionType}, Message: {Message}",
                    innerException.GetType().Name, innerException.Message);
                innerException = innerException.InnerException;
            }
        }
        
        // Return generic error model - NEVER include exception details
        var model = ErrorViewModel.Create(500, requestId);
        Response.StatusCode = 500;
        
        return View(model);
    }

    /// <summary>
    /// Test endpoint to verify error handling works (Development only)
    /// </summary>
    [Route("Error/Test/{type?}")]
    public IActionResult TestError(string? type)
    {
        // Only allow in development
        if (!_environment.IsDevelopment())
        {
            return NotFound();
        }

        return type?.ToLower() switch
        {
            "404" => NotFound(),
            "403" => Forbid(),
            "401" => Unauthorized(),
            "400" => BadRequest(),
            "exception" => throw new InvalidOperationException("This is a test exception to verify error handling."),
            "null" => throw new NullReferenceException("Test null reference exception"),
            "argument" => throw new ArgumentException("Test argument exception"),
            _ => Content("Use /Error/Test/404, /Error/Test/403, /Error/Test/401, /Error/Test/400, /Error/Test/exception, /Error/Test/null, or /Error/Test/argument")
        };
    }

    /// <summary>
    /// Sanitize user input before logging to prevent log injection attacks.
    /// Removes newlines, carriage returns, and other control characters that could
    /// be used to forge log entries or inject malicious content.
    /// </summary>
    private static string SanitizeLogInput(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;
        
        // Remove newlines, carriage returns, tabs, and other control characters
        // that could be used for log injection attacks
        var sanitized = Regex.Replace(input, @"[\r\n\t\x00-\x1F\x7F]", "_");
        
        // Limit length to prevent log flooding
        const int maxLength = 500;
        if (sanitized.Length > maxLength)
            sanitized = sanitized.Substring(0, maxLength) + "[TRUNCATED]";
        
        return sanitized;
    }
}

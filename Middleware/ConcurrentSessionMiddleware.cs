using Microsoft.AspNetCore.Identity;
using FreshFarmMarket.Models;
using FreshFarmMarket.Services;

namespace FreshFarmMarket.Middleware;

/// <summary>
/// Middleware to detect and prevent concurrent sessions (multiple logins from different devices/browsers).
/// When a user logs in from a new device, the previous session is automatically invalidated.
/// </summary>
public class ConcurrentSessionMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<ConcurrentSessionMiddleware> _logger;
    private const string SessionTokenCookieName = ".FreshFarmMarket.SessionToken";

    public ConcurrentSessionMiddleware(RequestDelegate next, ILogger<ConcurrentSessionMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(
        HttpContext context,
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        IAuditService auditService)
    {
        // Only check for authenticated users
        if (context.User.Identity?.IsAuthenticated == true)
        {
            var user = await userManager.GetUserAsync(context.User);
            
            if (user != null)
            {
                var cookieSessionToken = context.Request.Cookies[SessionTokenCookieName];
                
                // Check if the session token in cookie matches the one in database
                if (!string.IsNullOrEmpty(user.CurrentSessionToken) && 
                    !string.IsNullOrEmpty(cookieSessionToken) &&
                    user.CurrentSessionToken != cookieSessionToken)
                {
                    // Session token mismatch - user logged in from another device/browser
                    _logger.LogWarning(
                        "Concurrent session detected for user {UserId}. Session invalidated.", 
                        user.Id);
                    
                    // Log the concurrent session detection
                    await auditService.LogAsync(
                        user.Id, 
                        "ConcurrentSessionDetected", 
                        false, 
                        "Session invalidated due to login from another device/browser");
                    
                    // Sign out the current session
                    await signInManager.SignOutAsync();
                    
                    // Clear the session token cookie
                    context.Response.Cookies.Delete(SessionTokenCookieName);
                    
                    // Redirect to login with message
                    context.Response.Redirect("/Account/Login?sessionExpired=concurrent");
                    return;
                }
            }
        }

        await _next(context);
    }

    /// <summary>
    /// Generates a new session token for a user upon successful login.
    /// </summary>
    public static string GenerateSessionToken()
    {
        return Guid.NewGuid().ToString("N") + DateTime.UtcNow.Ticks.ToString("X");
    }

    /// <summary>
    /// Sets the session token cookie with secure settings.
    /// </summary>
    public static void SetSessionTokenCookie(HttpContext context, string token)
    {
        var cookieOptions = new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Expires = DateTimeOffset.UtcNow.AddMinutes(30),
            IsEssential = true
        };
        
        context.Response.Cookies.Append(SessionTokenCookieName, token, cookieOptions);
    }

    /// <summary>
    /// Clears the session token cookie.
    /// </summary>
    public static void ClearSessionTokenCookie(HttpContext context)
    {
        context.Response.Cookies.Delete(SessionTokenCookieName);
    }
}

/// <summary>
/// Extension methods for ConcurrentSessionMiddleware registration.
/// </summary>
public static class ConcurrentSessionMiddlewareExtensions
{
    public static IApplicationBuilder UseConcurrentSessionDetection(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<ConcurrentSessionMiddleware>();
    }
}

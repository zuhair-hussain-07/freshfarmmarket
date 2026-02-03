using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using FreshFarmMarket.Models;
using FreshFarmMarket.Services;

namespace FreshFarmMarket.Filters;

/// <summary>
/// Action filter that enforces password expiration policy.
/// Redirects users with expired passwords to force change password page.
/// </summary>
public class PasswordExpirationFilter : IAsyncActionFilter
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IPasswordHistoryService _passwordHistoryService;

    // Actions that should be exempt from password expiration check
    private static readonly HashSet<string> ExemptActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "ForceChangePassword",
        "ChangePassword",
        "Logout",
        "Login",
        "VerifyTwoFactor",
        "ResendOtp",
        "ForgotPassword",
        "ForgotPasswordConfirmation",
        "ResetPassword",
        "ResetPasswordConfirmation",
        "Lockout",
        "AccessDenied",
        "Register"
    };

    // Controllers that should be exempt
    private static readonly HashSet<string> ExemptControllers = new(StringComparer.OrdinalIgnoreCase)
    {
        "File" // File serving should always work
    };

    public PasswordExpirationFilter(
        UserManager<ApplicationUser> userManager,
        IPasswordHistoryService passwordHistoryService)
    {
        _userManager = userManager;
        _passwordHistoryService = passwordHistoryService;
    }

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        // Only check for authenticated users
        if (context.HttpContext.User.Identity?.IsAuthenticated != true)
        {
            await next();
            return;
        }

        // Get controller and action names
        var controllerName = context.RouteData.Values["controller"]?.ToString();
        var actionName = context.RouteData.Values["action"]?.ToString();

        // Skip exempt controllers
        if (!string.IsNullOrEmpty(controllerName) && ExemptControllers.Contains(controllerName))
        {
            await next();
            return;
        }

        // Skip exempt actions
        if (!string.IsNullOrEmpty(actionName) && ExemptActions.Contains(actionName))
        {
            await next();
            return;
        }

        // Skip AJAX requests (return 401 instead of redirect)
        if (context.HttpContext.Request.Headers["X-Requested-With"] == "XMLHttpRequest")
        {
            var user = await _userManager.GetUserAsync(context.HttpContext.User);
            if (user != null && await _passwordHistoryService.IsPasswordExpiredAsync(user))
            {
                context.Result = new UnauthorizedObjectResult(new { 
                    error = "PasswordExpired",
                    message = "Your password has expired. Please change your password to continue."
                });
                return;
            }
            await next();
            return;
        }

        // Check password expiration
        var currentUser = await _userManager.GetUserAsync(context.HttpContext.User);
        if (currentUser != null && await _passwordHistoryService.IsPasswordExpiredAsync(currentUser))
        {
            // Build return URL
            var returnUrl = context.HttpContext.Request.Path + context.HttpContext.Request.QueryString;
            
            context.Result = new RedirectToActionResult(
                "ForceChangePassword",
                "Account",
                new { returnUrl });
            return;
        }

        await next();
    }
}

/// <summary>
/// Extension methods for registering the password expiration filter
/// </summary>
public static class PasswordExpirationFilterExtensions
{
    /// <summary>
    /// Adds the password expiration filter to MVC options
    /// </summary>
    public static void AddPasswordExpirationFilter(this MvcOptions options)
    {
        options.Filters.Add<PasswordExpirationFilter>();
    }
}

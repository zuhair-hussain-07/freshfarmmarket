using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authorization;
using FreshFarmMarket.Models;
using FreshFarmMarket.ViewModels;
using FreshFarmMarket.Services;
using FreshFarmMarket.Data;
using FreshFarmMarket.Middleware;
using System.Security.Cryptography;

namespace FreshFarmMarket.Controllers;

public class AccountController : Controller
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly IEncryptionService _encryptionService;
    private readonly IFileUploadService _fileUploadService;
    private readonly IRecaptchaService _recaptchaService;
    private readonly IEmailService _emailService;
    private readonly IAuditService _auditService;
    private readonly IPasswordHistoryService _passwordHistoryService;
    private readonly IInputSanitizer _inputSanitizer;
    private readonly ApplicationDbContext _context;
    private readonly ILogger<AccountController> _logger;
    private readonly IConfiguration _configuration;

    public AccountController(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        IEncryptionService encryptionService,
        IFileUploadService fileUploadService,
        IRecaptchaService recaptchaService,
        IEmailService emailService,
        IAuditService auditService,
        IPasswordHistoryService passwordHistoryService,
        IInputSanitizer inputSanitizer,
        ApplicationDbContext context,
        ILogger<AccountController> logger,
        IConfiguration configuration)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _encryptionService = encryptionService;
        _fileUploadService = fileUploadService;
        _recaptchaService = recaptchaService;
        _emailService = emailService;
        _auditService = auditService;
        _passwordHistoryService = passwordHistoryService;
        _inputSanitizer = inputSanitizer;
        _context = context;
        _logger = logger;
        _configuration = configuration;
    }

    #region Register

    [HttpGet]
    public IActionResult Register()
    {
        ViewData["RecaptchaSiteKey"] = _configuration["Recaptcha:SiteKey"];
        return View(new RegisterViewModel());
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Register(RegisterViewModel model, [FromForm(Name = "g-recaptcha-response")] string? recaptchaToken)
    {
        ViewData["RecaptchaSiteKey"] = _configuration["Recaptcha:SiteKey"];
        
        if (!ModelState.IsValid)
        {
            return View(model);
        }

        // Verify reCAPTCHA v3
        var recaptchaResult = await _recaptchaService.VerifyTokenAsync(recaptchaToken ?? "", "register");
        if (!recaptchaResult.Success)
        {
            _logger.LogWarning("reCAPTCHA verification failed for registration: {Error}, Score: {Score}", 
                recaptchaResult.ErrorMessage, recaptchaResult.Score);
            ModelState.AddModelError(string.Empty, recaptchaResult.ErrorMessage ?? "reCAPTCHA verification failed");
            return View(model);
        }

        // Validate photo upload
        if (model.Photo == null || model.Photo.Length == 0)
        {
            ModelState.AddModelError("Photo", "Profile photo is required");
            return View(model);
        }

        // Check if email already exists
        var existingUser = await _userManager.FindByEmailAsync(model.Email);
        if (existingUser != null)
        {
            ModelState.AddModelError("Email", "Email is already registered");
            return View(model);
        }

        // Create ApplicationUser
        var user = new ApplicationUser
        {
            UserName = model.Email,
            Email = model.Email,
            CreatedAt = DateTime.UtcNow
        };

        // Create user with Identity
        var result = await _userManager.CreateAsync(user, model.Password);

        if (result.Succeeded)
        {
            _logger.LogInformation("User {Email} created successfully", model.Email);

            // Upload photo (stored outside wwwroot, served via FileController)
            var (uploadSuccess, photoFileId, uploadError) = await _fileUploadService.UploadPhotoAsync(model.Photo, user.Id);
            
            if (!uploadSuccess)
            {
                // Rollback user creation if photo upload fails
                await _userManager.DeleteAsync(user);
                ModelState.AddModelError("Photo", uploadError ?? "Failed to upload photo");
                return View(model);
            }

            // Create UserProfile with sanitized inputs
            var userProfile = new UserProfile
            {
                UserId = user.Id,
                FullName = model.FullName,
                Gender = model.Gender,
                MobileNumber = model.MobileNumber,
                DeliveryAddress = model.DeliveryAddress,
                AboutMe = _inputSanitizer.Sanitize(model.AboutMe), // XSS prevention
                PhotoPath = photoFileId,
                CreditCardEncrypted = _encryptionService.Encrypt(model.CreditCardNumber),
                CreatedAt = DateTime.UtcNow
            };

            _context.UserProfiles.Add(userProfile);
            await _context.SaveChangesAsync();

            // Assign Member role
            await _userManager.AddToRoleAsync(user, "Member");

            // Audit log
            await _auditService.LogAsync(user.Id, AuditActions.Register, true, "User registered successfully");

            _logger.LogInformation("User profile created for {Email}", model.Email);

            // Redirect to login page (do not auto sign-in)
            TempData["SuccessMessage"] = "Registration successful! Please log in with your credentials.";
            return RedirectToAction("Login");
        }

        // Add Identity errors to ModelState
        foreach (var error in result.Errors)
        {
            ModelState.AddModelError(string.Empty, error.Description);
        }

        return View(model);
    }

    #endregion

    #region Login with 2FA

    [HttpGet]
    public IActionResult Login(string? returnUrl = null, string? sessionExpired = null)
    {
        ViewData["ReturnUrl"] = returnUrl;
        ViewData["RecaptchaSiteKey"] = _configuration["Recaptcha:SiteKey"];
        
        // Show message if session was invalidated due to concurrent login
        if (sessionExpired == "concurrent")
        {
            ViewData["ConcurrentSessionMessage"] = "You have been logged out because your account was accessed from another device or browser.";
        }
        
        return View(new LoginViewModel());
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(LoginViewModel model, string? returnUrl = null, [FromForm(Name = "g-recaptcha-response")] string? recaptchaToken = null)
    {
        ViewData["ReturnUrl"] = returnUrl;
        ViewData["RecaptchaSiteKey"] = _configuration["Recaptcha:SiteKey"];
        
        if (!ModelState.IsValid)
        {
            return View(model);
        }

        // Verify reCAPTCHA v3
        var recaptchaResult = await _recaptchaService.VerifyTokenAsync(recaptchaToken ?? "", "login");
        if (!recaptchaResult.Success)
        {
            _logger.LogWarning("reCAPTCHA verification failed for login: {Error}, Score: {Score}", 
                recaptchaResult.ErrorMessage, recaptchaResult.Score);
            ModelState.AddModelError(string.Empty, recaptchaResult.ErrorMessage ?? "reCAPTCHA verification failed");
            return View(model);
        }

        // Check if user exists first
        var user = await _userManager.FindByEmailAsync(model.Email);
        
        if (user == null)
        {
            ModelState.AddModelError(string.Empty, "Invalid email or password");
            await _auditService.LogAsync("unknown", AuditActions.LoginFailed, false, $"Unknown email: {model.Email}");
            return View(model);
        }

        // Check if account is currently locked out
        if (await _userManager.IsLockedOutAsync(user))
        {
            var lockoutEnd = await _userManager.GetLockoutEndDateAsync(user);
            var remainingTime = lockoutEnd.HasValue 
                ? lockoutEnd.Value - DateTimeOffset.UtcNow 
                : TimeSpan.Zero;
            
            _logger.LogWarning("User {Email} attempted login while locked out", model.Email);
            await _auditService.LogAsync(user.Id, AuditActions.LoginFailed, false, "Account locked out");
            
            return RedirectToAction(nameof(Lockout), new { 
                remainingMinutes = Math.Ceiling(remainingTime.TotalMinutes) 
            });
        }

        // Verify password WITHOUT signing in (we need 2FA first)
        var passwordValid = await _userManager.CheckPasswordAsync(user, model.Password);
        
        if (!passwordValid)
        {
            await _userManager.AccessFailedAsync(user);
            var failedCount = await _userManager.GetAccessFailedCountAsync(user);
            var maxAttempts = 3;
            var remainingAttempts = maxAttempts - failedCount;

            await _auditService.LogAsync(user.Id, AuditActions.LoginFailed, false, $"Invalid password. Attempts: {failedCount}");

            if (await _userManager.IsLockedOutAsync(user))
            {
                var lockoutEnd = await _userManager.GetLockoutEndDateAsync(user);
                var remainingTime = lockoutEnd.HasValue 
                    ? lockoutEnd.Value - DateTimeOffset.UtcNow 
                    : TimeSpan.FromMinutes(5);
                
                await _auditService.LogAsync(user.Id, AuditActions.AccountLocked, true, "Account locked after failed attempts");
                return RedirectToAction(nameof(Lockout), new { remainingMinutes = Math.Ceiling(remainingTime.TotalMinutes) });
            }

            ModelState.AddModelError(string.Empty, 
                remainingAttempts <= 2 && remainingAttempts > 0
                    ? $"Invalid email or password. {remainingAttempts} attempt(s) remaining before lockout."
                    : "Invalid email or password");

            return View(model);
        }

        // Password valid - initiate 2FA
        var otpCode = GenerateOtp();
        var sessionId = Guid.NewGuid().ToString();
        var expirationMinutes = _configuration.GetValue<int>("TwoFactor:OtpExpirationMinutes", 5);

        // Invalidate existing sessions
        var existingSessions = await _context.TwoFactorSessions
            .Where(s => s.UserId == user.Id && !s.IsUsed && s.ExpiresAt > DateTime.UtcNow)
            .ToListAsync();
        
        foreach (var session in existingSessions)
        {
            session.IsUsed = true;
        }

        // Create new 2FA session
        var twoFactorSession = new TwoFactorSession
        {
            UserId = user.Id,
            OtpCode = otpCode,
            SessionId = sessionId,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddMinutes(expirationMinutes),
            ResendCount = 0,
            AttemptCount = 0
        };

        _context.TwoFactorSessions.Add(twoFactorSession);
        await _context.SaveChangesAsync();

        // Send OTP email
        var emailSent = await _emailService.SendOtpEmailAsync(user.Email!, otpCode, "Two-Factor Authentication");
        
        if (!emailSent)
        {
            _logger.LogError("Failed to send 2FA OTP email to {Email}", user.Email);
            ModelState.AddModelError(string.Empty, "Failed to send verification code. Please try again.");
            return View(model);
        }

        await _auditService.LogAsync(user.Id, AuditActions.TwoFactorSent, true, "2FA OTP sent to email");

        // Store session info in TempData
        TempData["2FA_SessionId"] = sessionId;
        TempData["2FA_UserId"] = user.Id;
        TempData["2FA_RememberMe"] = model.RememberMe;
        TempData["2FA_ReturnUrl"] = returnUrl;

        return RedirectToAction(nameof(VerifyTwoFactor));
    }

    [HttpGet]
    public async Task<IActionResult> VerifyTwoFactor()
    {
        var sessionId = TempData["2FA_SessionId"]?.ToString();
        var userId = TempData["2FA_UserId"]?.ToString();
        TempData.Keep();

        if (string.IsNullOrEmpty(sessionId) || string.IsNullOrEmpty(userId))
        {
            return RedirectToAction(nameof(Login));
        }

        var session = await _context.TwoFactorSessions
            .FirstOrDefaultAsync(s => s.SessionId == sessionId && s.UserId == userId);

        if (session == null || session.IsExpired || session.IsUsed)
        {
            TempData["Error"] = "Your verification session has expired. Please login again.";
            return RedirectToAction(nameof(Login));
        }

        var user = await _userManager.FindByIdAsync(userId);

        var model = new TwoFactorViewModel
        {
            Email = MaskEmail(user?.Email ?? ""),
            ReturnUrl = TempData["2FA_ReturnUrl"]?.ToString(),
            RemainingSeconds = (int)(session.ExpiresAt - DateTime.UtcNow).TotalSeconds,
            CanResend = session.CanResend,
            ResendCooldownSeconds = session.LastResendAt.HasValue 
                ? Math.Max(0, 60 - (int)(DateTime.UtcNow - session.LastResendAt.Value).TotalSeconds) 
                : 0,
            ResendsRemaining = 3 - session.ResendCount
        };

        return View(model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> VerifyTwoFactor(TwoFactorViewModel model)
    {
        var sessionId = TempData["2FA_SessionId"]?.ToString();
        var userId = TempData["2FA_UserId"]?.ToString();
        var rememberMe = TempData["2FA_RememberMe"] as bool? ?? false;
        var returnUrl = TempData["2FA_ReturnUrl"]?.ToString();

        if (string.IsNullOrEmpty(sessionId) || string.IsNullOrEmpty(userId))
        {
            return RedirectToAction(nameof(Login));
        }

        var session = await _context.TwoFactorSessions
            .FirstOrDefaultAsync(s => s.SessionId == sessionId && s.UserId == userId);

        if (session == null)
        {
            TempData["Error"] = "Invalid verification session. Please login again.";
            return RedirectToAction(nameof(Login));
        }

        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            return RedirectToAction(nameof(Login));
        }

        if (session.IsExpired)
        {
            await _auditService.LogAsync(userId, AuditActions.TwoFactorFailed, false, "OTP expired");
            TempData["Error"] = "Your verification code has expired. Please login again.";
            return RedirectToAction(nameof(Login));
        }

        if (session.IsUsed)
        {
            TempData["Error"] = "This verification session has already been used. Please login again.";
            return RedirectToAction(nameof(Login));
        }

        if (session.IsTooManyAttempts)
        {
            session.IsUsed = true;
            await _context.SaveChangesAsync();
            await _auditService.LogAsync(userId, AuditActions.TwoFactorFailed, false, "Too many OTP attempts");
            TempData["Error"] = "Too many failed attempts. Please login again.";
            return RedirectToAction(nameof(Login));
        }

        // Verify OTP
        if (model.OtpCode != session.OtpCode)
        {
            session.AttemptCount++;
            await _context.SaveChangesAsync();
            
            var attemptsRemaining = 3 - session.AttemptCount;
            await _auditService.LogAsync(userId, AuditActions.TwoFactorFailed, false, $"Invalid OTP. Attempts: {session.AttemptCount}");

            TempData["2FA_SessionId"] = sessionId;
            TempData["2FA_UserId"] = userId;
            TempData["2FA_RememberMe"] = rememberMe;
            TempData["2FA_ReturnUrl"] = returnUrl;

            ModelState.AddModelError("OtpCode", 
                attemptsRemaining > 0 
                    ? $"Invalid code. {attemptsRemaining} attempt(s) remaining." 
                    : "Invalid code.");

            model.Email = MaskEmail(user.Email ?? "");
            model.RemainingSeconds = (int)(session.ExpiresAt - DateTime.UtcNow).TotalSeconds;
            model.CanResend = session.CanResend;
            model.ResendsRemaining = 3 - session.ResendCount;
            return View(model);
        }

        // OTP valid - complete login
        session.IsUsed = true;
        await _context.SaveChangesAsync();

        await _userManager.ResetAccessFailedCountAsync(user);
        user.LastLoginAt = DateTime.UtcNow;
        
        // Generate and store session token for concurrent login detection
        var sessionToken = ConcurrentSessionMiddleware.GenerateSessionToken();
        user.CurrentSessionToken = sessionToken;
        await _userManager.UpdateAsync(user);

        await _signInManager.SignInAsync(user, isPersistent: rememberMe);
        
        // Set the session token cookie
        ConcurrentSessionMiddleware.SetSessionTokenCookie(HttpContext, sessionToken);

        await _auditService.LogAsync(userId, AuditActions.TwoFactorSuccess, true, "2FA verification successful");
        await _auditService.LogAsync(userId, AuditActions.Login, true, "Login successful");

        return LocalRedirect(returnUrl ?? "/");
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ResendOtp()
    {
        var sessionId = TempData["2FA_SessionId"]?.ToString();
        var userId = TempData["2FA_UserId"]?.ToString();
        TempData.Keep();

        if (string.IsNullOrEmpty(sessionId) || string.IsNullOrEmpty(userId))
        {
            return Json(new { success = false, message = "Session expired. Please login again." });
        }

        var session = await _context.TwoFactorSessions
            .FirstOrDefaultAsync(s => s.SessionId == sessionId && s.UserId == userId);

        if (session == null || session.IsUsed || session.IsExpired)
        {
            return Json(new { success = false, message = "Session expired. Please login again." });
        }

        if (!session.CanResend)
        {
            var cooldownRemaining = session.LastResendAt.HasValue 
                ? Math.Max(0, 60 - (int)(DateTime.UtcNow - session.LastResendAt.Value).TotalSeconds)
                : 0;

            if (session.ResendCount >= 3)
            {
                return Json(new { success = false, message = "Maximum resend limit reached. Please login again." });
            }

            return Json(new { success = false, message = $"Please wait {cooldownRemaining} seconds.", cooldown = cooldownRemaining });
        }

        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            return Json(new { success = false, message = "User not found." });
        }

        var newOtpCode = GenerateOtp();
        var expirationMinutes = _configuration.GetValue<int>("TwoFactor:OtpExpirationMinutes", 5);

        session.OtpCode = newOtpCode;
        session.ExpiresAt = DateTime.UtcNow.AddMinutes(expirationMinutes);
        session.ResendCount++;
        session.LastResendAt = DateTime.UtcNow;
        session.AttemptCount = 0;
        await _context.SaveChangesAsync();

        var emailSent = await _emailService.SendOtpEmailAsync(user.Email!, newOtpCode, "Two-Factor Authentication");

        if (!emailSent)
        {
            return Json(new { success = false, message = "Failed to send code. Please try again." });
        }

        await _auditService.LogAsync(userId, AuditActions.TwoFactorResend, true, $"OTP resent. Count: {session.ResendCount}");

        return Json(new { 
            success = true, 
            message = "A new verification code has been sent to your email.",
            remainingSeconds = expirationMinutes * 60,
            resendsRemaining = 3 - session.ResendCount
        });
    }

    #endregion

    #region Logout and Other

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        var userId = _userManager.GetUserId(User);
        var user = await _userManager.GetUserAsync(User);
        
        // Clear the session token in database
        if (user != null)
        {
            user.CurrentSessionToken = null;
            await _userManager.UpdateAsync(user);
        }
        
        await _signInManager.SignOutAsync();
        
        // Clear the session token cookie
        ConcurrentSessionMiddleware.ClearSessionTokenCookie(HttpContext);
        
        if (!string.IsNullOrEmpty(userId))
        {
            await _auditService.LogAsync(userId, AuditActions.Logout, true);
        }
        
        return RedirectToAction("Index", "Home");
    }

    [HttpGet]
    public IActionResult Lockout(double remainingMinutes = 5)
    {
        ViewData["RemainingMinutes"] = Math.Max(0, remainingMinutes);
        return View();
    }

    [HttpGet]
    public IActionResult AccessDenied()
    {
        return View();
    }

    /// <summary>
    /// API endpoint for checking session validity (used by client-side polling).
    /// Returns JSON indicating if the session is still valid.
    /// </summary>
    [HttpGet]
    [Authorize]
    public async Task<IActionResult> CheckSession()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user == null)
        {
            return Json(new { valid = false, reason = "user_not_found" });
        }

        var cookieSessionToken = Request.Cookies[".FreshFarmMarket.SessionToken"];
        
        // Check if session tokens match
        if (!string.IsNullOrEmpty(user.CurrentSessionToken) && 
            !string.IsNullOrEmpty(cookieSessionToken) &&
            user.CurrentSessionToken != cookieSessionToken)
        {
            return Json(new { valid = false, reason = "concurrent_session" });
        }

        return Json(new { valid = true });
    }

    #endregion

    #region Change Password

    /// <summary>
    /// Display change password form (authenticated users only)
    /// </summary>
    [Authorize]
    [HttpGet]
    public async Task<IActionResult> ChangePassword()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user == null)
        {
            return RedirectToAction(nameof(Login));
        }

        var policy = _passwordHistoryService.GetPolicySettings();
        ViewData["HistoryCount"] = policy.HistoryCount;
        ViewData["MinAgeHours"] = policy.MinimumAgeHours;
        ViewData["MaxAgeDays"] = policy.MaximumAgeDays;

        // Check minimum password age
        var (canChange, remainingTime) = await _passwordHistoryService.CanChangePasswordAsync(user);
        if (!canChange)
        {
            var hours = remainingTime?.TotalHours ?? 0;
            ViewData["CannotChangeYet"] = true;
            ViewData["RemainingHours"] = hours;
        }
        else
        {
            ViewData["CannotChangeYet"] = false;
        }

        return View(new ChangePasswordViewModel());
    }

    /// <summary>
    /// Process change password request
    /// </summary>
    [Authorize]
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ChangePassword(ChangePasswordViewModel model)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user == null)
        {
            return RedirectToAction(nameof(Login));
        }

        var policy = _passwordHistoryService.GetPolicySettings();
        ViewData["HistoryCount"] = policy.HistoryCount;
        ViewData["MinAgeHours"] = policy.MinimumAgeHours;
        ViewData["MaxAgeDays"] = policy.MaximumAgeDays;

        if (!ModelState.IsValid)
        {
            return View(model);
        }

        // Check minimum password age
        var (canChange, remainingTime) = await _passwordHistoryService.CanChangePasswordAsync(user);
        if (!canChange)
        {
            var hours = remainingTime?.TotalHours ?? 0;
            ModelState.AddModelError(string.Empty, $"You cannot change your password yet. Please wait {hours:F1} more hours.");
            await _auditService.LogAsync(user.Id, AuditActions.PasswordChanged, false, "Minimum password age not met");
            return View(model);
        }

        // Check if new password is in history
        if (await _passwordHistoryService.IsPasswordInHistoryAsync(user.Id, model.NewPassword))
        {
            ModelState.AddModelError("NewPassword", $"You cannot reuse any of your last {policy.HistoryCount} passwords.");
            await _auditService.LogAsync(user.Id, AuditActions.PasswordChanged, false, "Password reuse attempted");
            return View(model);
        }

        // Check new password is different from current
        if (model.CurrentPassword == model.NewPassword)
        {
            ModelState.AddModelError("NewPassword", "New password must be different from your current password.");
            return View(model);
        }

        // Attempt password change
        var result = await _userManager.ChangePasswordAsync(user, model.CurrentPassword, model.NewPassword);

        if (result.Succeeded)
        {
            // Add current password to history before it's changed
            await _passwordHistoryService.AddToHistoryAsync(user.Id, user.PasswordHash!);

            // Update password changed timestamp
            user.PasswordChangedAt = DateTime.UtcNow;
            await _userManager.UpdateAsync(user);

            // Refresh sign-in cookie
            await _signInManager.RefreshSignInAsync(user);

            await _auditService.LogAsync(user.Id, AuditActions.PasswordChanged, true, "Password changed successfully");
            _logger.LogInformation("User {UserId} changed their password", user.Id);

            TempData["Success"] = "Your password has been changed successfully.";
            return RedirectToAction("Index", "Home");
        }

        foreach (var error in result.Errors)
        {
            ModelState.AddModelError(string.Empty, error.Description);
        }

        await _auditService.LogAsync(user.Id, AuditActions.PasswordChanged, false, "Password change failed");
        return View(model);
    }

    #endregion

    #region Forgot Password

    /// <summary>
    /// Display forgot password form
    /// </summary>
    [HttpGet]
    public IActionResult ForgotPassword()
    {
        ViewData["RecaptchaSiteKey"] = _configuration["Recaptcha:SiteKey"];
        return View(new ForgotPasswordViewModel());
    }

    /// <summary>
    /// Process forgot password request - sends reset link via email
    /// Uses generic response to prevent account enumeration
    /// </summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ForgotPassword(ForgotPasswordViewModel model, [FromForm(Name = "g-recaptcha-response")] string? recaptchaToken)
    {
        ViewData["RecaptchaSiteKey"] = _configuration["Recaptcha:SiteKey"];

        if (!ModelState.IsValid)
        {
            return View(model);
        }

        // Verify reCAPTCHA
        var recaptchaResult = await _recaptchaService.VerifyTokenAsync(recaptchaToken ?? "", "forgot_password");
        if (!recaptchaResult.Success)
        {
            _logger.LogWarning("reCAPTCHA verification failed for forgot password");
            ModelState.AddModelError(string.Empty, "Verification failed. Please try again.");
            return View(model);
        }

        var user = await _userManager.FindByEmailAsync(model.Email);

        // SECURITY: Always show success message to prevent account enumeration
        // Log internally for audit purposes
        if (user == null)
        {
            _logger.LogWarning("Password reset requested for non-existent email: {Email}", model.Email);
            await _auditService.LogAsync("unknown", AuditActions.PasswordResetRequested, false, $"Unknown email: {model.Email}");
            
            // Return same success message regardless
            return RedirectToAction(nameof(ForgotPasswordConfirmation));
        }

        // Generate password reset token
        var token = await _userManager.GeneratePasswordResetTokenAsync(user);
        
        // Create reset link
        var resetLink = Url.Action(
            nameof(ResetPassword),
            "Account",
            new { email = user.Email, token },
            Request.Scheme);

        // Send email
        var emailSent = await _emailService.SendPasswordResetEmailAsync(user.Email!, resetLink!);

        if (emailSent)
        {
            await _auditService.LogAsync(user.Id, AuditActions.PasswordResetRequested, true, "Reset email sent");
            _logger.LogInformation("Password reset email sent to {Email}", user.Email);
        }
        else
        {
            await _auditService.LogAsync(user.Id, AuditActions.PasswordResetRequested, false, "Email sending failed");
            _logger.LogError("Failed to send password reset email to {Email}", user.Email);
        }

        // Always redirect to confirmation (prevent enumeration)
        return RedirectToAction(nameof(ForgotPasswordConfirmation));
    }

    /// <summary>
    /// Confirmation page after forgot password request
    /// </summary>
    [HttpGet]
    public IActionResult ForgotPasswordConfirmation()
    {
        return View();
    }

    #endregion

    #region Reset Password

    /// <summary>
    /// Display reset password form (accessed via email link)
    /// </summary>
    [HttpGet]
    public IActionResult ResetPassword(string? email, string? token)
    {
        if (string.IsNullOrEmpty(email) || string.IsNullOrEmpty(token))
        {
            return RedirectToAction(nameof(Login));
        }

        var model = new ResetPasswordViewModel
        {
            Email = email,
            Token = token
        };

        return View(model);
    }

    /// <summary>
    /// Process password reset
    /// </summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ResetPassword(ResetPasswordViewModel model)
    {
        if (!ModelState.IsValid)
        {
            return View(model);
        }

        var user = await _userManager.FindByEmailAsync(model.Email);

        // SECURITY: Generic error message to prevent enumeration
        if (user == null)
        {
            _logger.LogWarning("Password reset attempted for non-existent email: {Email}", model.Email);
            return RedirectToAction(nameof(ResetPasswordConfirmation));
        }

        // Check if new password is in history
        if (await _passwordHistoryService.IsPasswordInHistoryAsync(user.Id, model.Password))
        {
            var policy = _passwordHistoryService.GetPolicySettings();
            ModelState.AddModelError("Password", $"You cannot reuse any of your last {policy.HistoryCount} passwords.");
            await _auditService.LogAsync(user.Id, AuditActions.PasswordReset, false, "Password reuse attempted during reset");
            return View(model);
        }

        // Add current password to history before reset
        if (!string.IsNullOrEmpty(user.PasswordHash))
        {
            await _passwordHistoryService.AddToHistoryAsync(user.Id, user.PasswordHash);
        }

        var result = await _userManager.ResetPasswordAsync(user, model.Token, model.Password);

        if (result.Succeeded)
        {
            // Update password changed timestamp
            user.PasswordChangedAt = DateTime.UtcNow;
            await _userManager.UpdateAsync(user);

            await _auditService.LogAsync(user.Id, AuditActions.PasswordReset, true, "Password reset successful");
            _logger.LogInformation("Password reset successful for user {UserId}", user.Id);

            return RedirectToAction(nameof(ResetPasswordConfirmation));
        }

        // Check for token expiration specifically
        if (result.Errors.Any(e => e.Code == "InvalidToken"))
        {
            await _auditService.LogAsync(user.Id, AuditActions.PasswordReset, false, "Invalid or expired token");
            ModelState.AddModelError(string.Empty, "This password reset link has expired or is invalid. Please request a new one.");
            return View(model);
        }

        foreach (var error in result.Errors)
        {
            ModelState.AddModelError(string.Empty, error.Description);
        }

        await _auditService.LogAsync(user.Id, AuditActions.PasswordReset, false, "Password reset failed");
        return View(model);
    }

    /// <summary>
    /// Confirmation page after successful password reset
    /// </summary>
    [HttpGet]
    public IActionResult ResetPasswordConfirmation()
    {
        return View();
    }

    #endregion

    #region Force Change Password (Expired Password)

    /// <summary>
    /// Force password change when password has expired
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> ForceChangePassword(string? returnUrl = null)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user == null)
        {
            return RedirectToAction(nameof(Login));
        }

        var policy = _passwordHistoryService.GetPolicySettings();
        var model = new ForceChangePasswordViewModel
        {
            ReturnUrl = returnUrl,
            Message = $"Your password has expired and must be changed. Passwords expire every {policy.MaximumAgeDays} days for security."
        };

        ViewData["MaxAgeDays"] = policy.MaximumAgeDays;
        ViewData["HistoryCount"] = policy.HistoryCount;

        return View(model);
    }

    /// <summary>
    /// Process forced password change
    /// </summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ForceChangePassword(ForceChangePasswordViewModel model)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user == null)
        {
            return RedirectToAction(nameof(Login));
        }

        var policy = _passwordHistoryService.GetPolicySettings();
        ViewData["MaxAgeDays"] = policy.MaximumAgeDays;
        ViewData["HistoryCount"] = policy.HistoryCount;

        if (!ModelState.IsValid)
        {
            model.Message = $"Your password has expired and must be changed.";
            return View(model);
        }

        // Verify current password
        var passwordValid = await _userManager.CheckPasswordAsync(user, model.CurrentPassword);
        if (!passwordValid)
        {
            ModelState.AddModelError("CurrentPassword", "Current password is incorrect.");
            model.Message = $"Your password has expired and must be changed.";
            return View(model);
        }

        // Check password history
        if (await _passwordHistoryService.IsPasswordInHistoryAsync(user.Id, model.NewPassword))
        {
            ModelState.AddModelError("NewPassword", $"You cannot reuse any of your last {policy.HistoryCount} passwords.");
            model.Message = $"Your password has expired and must be changed.";
            await _auditService.LogAsync(user.Id, AuditActions.PasswordChanged, false, "Password reuse during forced change");
            return View(model);
        }

        // Check new password is different
        if (model.CurrentPassword == model.NewPassword)
        {
            ModelState.AddModelError("NewPassword", "New password must be different from your current password.");
            model.Message = $"Your password has expired and must be changed.";
            return View(model);
        }

        // Add current password to history
        await _passwordHistoryService.AddToHistoryAsync(user.Id, user.PasswordHash!);

        // Change password
        var result = await _userManager.ChangePasswordAsync(user, model.CurrentPassword, model.NewPassword);

        if (result.Succeeded)
        {
            user.PasswordChangedAt = DateTime.UtcNow;
            await _userManager.UpdateAsync(user);
            await _signInManager.RefreshSignInAsync(user);

            await _auditService.LogAsync(user.Id, AuditActions.PasswordChanged, true, "Forced password change completed");
            _logger.LogInformation("User {UserId} completed forced password change", user.Id);

            TempData["Success"] = "Your password has been updated successfully.";
            return LocalRedirect(model.ReturnUrl ?? "/");
        }

        foreach (var error in result.Errors)
        {
            ModelState.AddModelError(string.Empty, error.Description);
        }

        model.Message = $"Your password has expired and must be changed.";
        return View(model);
    }

    #endregion

    #region Helpers

    private static string GenerateOtp()
    {
        using var rng = RandomNumberGenerator.Create();
        var bytes = new byte[4];
        rng.GetBytes(bytes);
        var number = BitConverter.ToUInt32(bytes, 0) % 1000000;
        return number.ToString("D6");
    }

    private static string MaskEmail(string email)
    {
        if (string.IsNullOrEmpty(email)) return "";
        var parts = email.Split('@');
        if (parts.Length != 2) return email;
        var local = parts[0];
        var domain = parts[1];
        if (local.Length <= 2) return $"{local[0]}***@{domain}";
        return $"{local[0]}{new string('*', Math.Min(local.Length - 2, 5))}{local[^1]}@{domain}";
    }

    #endregion
}

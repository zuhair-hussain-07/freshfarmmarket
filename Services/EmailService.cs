using SendGrid;
using SendGrid.Helpers.Mail;

namespace FreshFarmMarket.Services;

public interface IEmailService
{
    Task<bool> SendOtpEmailAsync(string toEmail, string otpCode, string purpose);
    Task<bool> SendPasswordResetEmailAsync(string toEmail, string resetLink);
    Task<bool> SendEmailAsync(string toEmail, string subject, string htmlContent);
}

public class EmailService : IEmailService
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<EmailService> _logger;
    private readonly string _apiKey;
    private readonly string _fromEmail;
    private readonly string _fromName;

    public EmailService(IConfiguration configuration, ILogger<EmailService> logger)
    {
        _configuration = configuration;
        _logger = logger;
        _apiKey = configuration["SendGrid:ApiKey"] 
            ?? Environment.GetEnvironmentVariable("SENDGRID_APIKEY")
            ?? throw new InvalidOperationException("SendGrid:ApiKey not configured. Set SENDGRID_APIKEY in .env file.");
        _fromEmail = configuration["SendGrid:FromEmail"] 
            ?? Environment.GetEnvironmentVariable("SENDGRID_FROMEMAIL")
            ?? throw new InvalidOperationException("SendGrid:FromEmail not configured. Set SENDGRID_FROMEMAIL in .env file.");
        _fromName = configuration["SendGrid:FromName"] 
            ?? Environment.GetEnvironmentVariable("SENDGRID_FROMNAME")
            ?? "Fresh Farm Market";
    }

    public async Task<bool> SendOtpEmailAsync(string toEmail, string otpCode, string purpose)
    {
        var subject = $"Fresh Farm Market - Your {purpose} Code";
        var htmlContent = $@"
            <div style='font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;'>
                <div style='background-color: #198754; color: white; padding: 20px; text-align: center;'>
                    <h1 style='margin: 0;'>🌿 Fresh Farm Market</h1>
                </div>
                <div style='padding: 30px; background-color: #f8f9fa;'>
                    <h2 style='color: #333;'>Your {purpose} Code</h2>
                    <p>Please use the following code to complete your {purpose.ToLower()}:</p>
                    <div style='background-color: #198754; color: white; font-size: 32px; font-weight: bold; 
                                text-align: center; padding: 20px; margin: 20px 0; border-radius: 8px; 
                                letter-spacing: 8px;'>
                        {otpCode}
                    </div>
                    <p style='color: #dc3545; font-weight: bold;'>
                        ⚠️ This code expires in 5 minutes.
                    </p>
                    <p style='color: #666; font-size: 14px;'>
                        If you did not request this code, please ignore this email or contact support 
                        if you have concerns about your account security.
                    </p>
                </div>
                <div style='padding: 15px; background-color: #333; color: #999; text-align: center; font-size: 12px;'>
                    <p style='margin: 0;'>© {DateTime.Now.Year} Fresh Farm Market. All rights reserved.</p>
                    <p style='margin: 5px 0 0 0;'>This is an automated message, please do not reply.</p>
                </div>
            </div>";

        return await SendEmailAsync(toEmail, subject, htmlContent);
    }

    public async Task<bool> SendPasswordResetEmailAsync(string toEmail, string resetLink)
    {
        var subject = "Fresh Farm Market - Reset Your Password";
        var htmlContent = $@"
            <div style='font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;'>
                <div style='background-color: #198754; color: white; padding: 20px; text-align: center;'>
                    <h1 style='margin: 0;'>🌿 Fresh Farm Market</h1>
                </div>
                <div style='padding: 30px; background-color: #f8f9fa;'>
                    <h2 style='color: #333;'>Reset Your Password</h2>
                    <p>We received a request to reset your password. Click the button below to proceed:</p>
                    <div style='text-align: center; margin: 30px 0;'>
                        <a href='{resetLink}' style='background-color: #198754; color: white; padding: 15px 30px; 
                                                     text-decoration: none; border-radius: 5px; font-weight: bold;
                                                     display: inline-block;'>
                            Reset Password
                        </a>
                    </div>
                    <p style='color: #dc3545; font-weight: bold;'>
                        ⚠️ This link expires in 1 hour.
                    </p>
                    <p style='color: #666; font-size: 14px;'>
                        If you did not request a password reset, please ignore this email.
                        Your password will remain unchanged.
                    </p>
                </div>
                <div style='padding: 15px; background-color: #333; color: #999; text-align: center; font-size: 12px;'>
                    <p style='margin: 0;'>© {DateTime.Now.Year} Fresh Farm Market. All rights reserved.</p>
                </div>
            </div>";

        return await SendEmailAsync(toEmail, subject, htmlContent);
    }

    public async Task<bool> SendEmailAsync(string toEmail, string subject, string htmlContent)
    {
        try
        {
            var client = new SendGridClient(_apiKey);
            var from = new EmailAddress(_fromEmail, _fromName);
            var to = new EmailAddress(toEmail);
            var plainTextContent = StripHtml(htmlContent);
            var msg = MailHelper.CreateSingleEmail(from, to, subject, plainTextContent, htmlContent);

            var response = await client.SendEmailAsync(msg);

            if (response.IsSuccessStatusCode)
            {
                // Mask email address in logs to prevent exposure of private information
                _logger.LogInformation("Email sent successfully to {Email}, Subject: {Subject}", 
                    MaskEmail(toEmail), subject);
                return true;
            }
            else
            {
                var body = await response.Body.ReadAsStringAsync();
                // Mask email and sanitize response body to prevent sensitive data exposure
                _logger.LogError("Failed to send email to {Email}. Status: {Status}", 
                    MaskEmail(toEmail), response.StatusCode);
                return false;
            }
        }
        catch (Exception ex)
        {
            // Mask email in error logs
            _logger.LogError(ex, "Error sending email to {Email}", MaskEmail(toEmail));
            return false;
        }
    }

    private static string StripHtml(string html)
    {
        // Simple HTML stripping for plain text version
        return System.Text.RegularExpressions.Regex.Replace(html, "<[^>]*>", " ")
            .Replace("&nbsp;", " ")
            .Replace("  ", " ")
            .Trim();
    }

    /// <summary>
    /// Mask email address in logs to protect user privacy.
    /// Shows first 2 chars, then ***, then domain.
    /// </summary>
    private static string MaskEmail(string email)
    {
        if (string.IsNullOrEmpty(email))
            return "***";

        var atIndex = email.IndexOf('@');
        if (atIndex <= 0)
            return "***@***";

        var localPart = email[..atIndex];
        var domain = email[(atIndex + 1)..];

        // Show first 2 characters of local part if available
        var visibleChars = Math.Min(2, localPart.Length);
        var maskedLocal = localPart[..visibleChars] + "***";

        return $"{maskedLocal}@{domain}";
    }
}

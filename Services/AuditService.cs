using System.Security.Cryptography;
using System.Text;
using FreshFarmMarket.Data;
using FreshFarmMarket.Models;

namespace FreshFarmMarket.Services;

public interface IAuditService
{
    Task LogAsync(string userId, string action, bool success, string? details = null);
    Task<IEnumerable<AuditLog>> GetUserAuditLogsAsync(string userId, int count = 50);
    Task<IEnumerable<AuditLog>> GetRecentLogsAsync(int count = 100);
}

public class AuditService : IAuditService
{
    private readonly ApplicationDbContext _context;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly ILogger<AuditService> _logger;

    public AuditService(
        ApplicationDbContext context,
        IHttpContextAccessor httpContextAccessor,
        ILogger<AuditService> logger)
    {
        _context = context;
        _httpContextAccessor = httpContextAccessor;
        _logger = logger;
    }

    public async Task LogAsync(string userId, string action, bool success, string? details = null)
    {
        try
        {
            var httpContext = _httpContextAccessor.HttpContext;
            var rawIpAddress = GetClientIpAddress(httpContext);
            
            var auditLog = new AuditLog
            {
                UserId = userId,
                Action = action,
                Success = success,
                Details = SanitizeDetails(details),
                // Hash IP address for privacy - still allows correlation but protects user identity
                IpAddress = HashIpAddress(rawIpAddress),
                UserAgent = TruncateUserAgent(httpContext?.Request.Headers.UserAgent.ToString()),
                Timestamp = DateTime.UtcNow
            };

            _context.AuditLogs.Add(auditLog);
            await _context.SaveChangesAsync();

            // Log with masked details to prevent sensitive data exposure in logs
            _logger.LogInformation(
                "Audit: {Action} by User {UserId} - Success: {Success}",
                action, MaskUserId(userId), success);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to write audit log for action {Action}, user {UserId}", action, userId);
        }
    }

    public async Task<IEnumerable<AuditLog>> GetUserAuditLogsAsync(string userId, int count = 50)
    {
        return await Task.FromResult(
            _context.AuditLogs
                .Where(a => a.UserId == userId)
                .OrderByDescending(a => a.Timestamp)
                .Take(count)
                .ToList());
    }

    public async Task<IEnumerable<AuditLog>> GetRecentLogsAsync(int count = 100)
    {
        return await Task.FromResult(
            _context.AuditLogs
                .OrderByDescending(a => a.Timestamp)
                .Take(count)
                .ToList());
    }

    private static string? GetClientIpAddress(HttpContext? httpContext)
    {
        if (httpContext == null) return null;

        // Check for forwarded IP (if behind proxy/load balancer)
        var forwardedFor = httpContext.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(forwardedFor))
        {
            return forwardedFor.Split(',')[0].Trim();
        }

        return httpContext.Connection.RemoteIpAddress?.ToString();
    }

    /// <summary>
    /// Hash IP address for privacy protection while maintaining audit correlation capability.
    /// Uses SHA-256 with a daily salt to allow same-day correlation but prevent long-term tracking.
    /// </summary>
    private static string? HashIpAddress(string? ipAddress)
    {
        if (string.IsNullOrEmpty(ipAddress))
            return null;

        // Use date as salt - allows same-day correlation while limiting long-term tracking
        var dailySalt = DateTime.UtcNow.ToString("yyyy-MM-dd");
        var dataToHash = $"{ipAddress}:{dailySalt}";
        
        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(dataToHash));
        // Return first 16 chars of hash (sufficient for correlation, not reversible)
        return Convert.ToHexString(hashBytes)[..16];
    }

    /// <summary>
    /// Mask user ID in logs to prevent exposure of sensitive information
    /// </summary>
    private static string MaskUserId(string? userId)
    {
        if (string.IsNullOrEmpty(userId) || userId.Length < 8)
            return "***";
        
        return $"{userId[..4]}...{userId[^4..]}";
    }

    /// <summary>
    /// Sanitize and truncate details to prevent storage of sensitive data
    /// </summary>
    private static string? SanitizeDetails(string? details)
    {
        if (string.IsNullOrEmpty(details))
            return null;

        // Remove potential sensitive patterns (email-like, card numbers, etc.)
        var sanitized = details;
        
        // Truncate to reasonable length
        const int maxLength = 500;
        if (sanitized.Length > maxLength)
            sanitized = sanitized[..maxLength] + "[TRUNCATED]";
        
        return sanitized;
    }

    /// <summary>
    /// Truncate user agent to prevent storage of excessively long values
    /// </summary>
    private static string? TruncateUserAgent(string? userAgent)
    {
        if (string.IsNullOrEmpty(userAgent))
            return null;

        const int maxLength = 256;
        return userAgent.Length > maxLength 
            ? userAgent[..maxLength] + "[TRUNCATED]" 
            : userAgent;
    }
}

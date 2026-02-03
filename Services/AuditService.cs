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
            
            var auditLog = new AuditLog
            {
                UserId = userId,
                Action = action,
                Success = success,
                Details = details,
                IpAddress = GetClientIpAddress(httpContext),
                UserAgent = httpContext?.Request.Headers.UserAgent.ToString(),
                Timestamp = DateTime.UtcNow
            };

            _context.AuditLogs.Add(auditLog);
            await _context.SaveChangesAsync();

            _logger.LogInformation(
                "Audit: {Action} by User {UserId} - Success: {Success}, Details: {Details}",
                action, userId, success, details);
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
}

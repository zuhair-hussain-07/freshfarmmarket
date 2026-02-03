using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using FreshFarmMarket.Data;
using FreshFarmMarket.Models;
using FreshFarmMarket.ViewModels;
using FreshFarmMarket.Services;

namespace FreshFarmMarket.Controllers;

/// <summary>
/// Admin controller for user management and security operations
/// Requires Admin role for all actions
/// </summary>
[Authorize(Roles = "Admin")]
public class AdminController : Controller
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ApplicationDbContext _context;
    private readonly IAuditService _auditService;
    private readonly ILogger<AdminController> _logger;

    public AdminController(
        UserManager<ApplicationUser> userManager,
        ApplicationDbContext context,
        IAuditService auditService,
        ILogger<AdminController> logger)
    {
        _userManager = userManager;
        _context = context;
        _auditService = auditService;
        _logger = logger;
    }

    /// <summary>
    /// Admin dashboard - overview of users and security status
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> Index()
    {
        var users = await _userManager.Users.ToListAsync();
        var lockedOutCount = 0;

        foreach (var user in users)
        {
            if (await _userManager.IsLockedOutAsync(user))
            {
                lockedOutCount++;
            }
        }

        // Get audit log stats
        var totalAuditLogs = await _context.AuditLogs.CountAsync();
        var twentyFourHoursAgo = DateTime.UtcNow.AddHours(-24);
        var failedLogins24h = await _context.AuditLogs
            .CountAsync(a => a.Action == AuditActions.LoginFailed && a.Timestamp >= twentyFourHoursAgo);

        ViewData["TotalUsers"] = users.Count;
        ViewData["LockedOutUsers"] = lockedOutCount;
        ViewData["TotalAuditLogs"] = totalAuditLogs;
        ViewData["FailedLogins24h"] = failedLogins24h;

        return View();
    }

    /// <summary>
    /// List all users with filtering options
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> Users(string? search, string? status)
    {
        var usersQuery = _userManager.Users.AsQueryable();

        // Apply search filter
        if (!string.IsNullOrEmpty(search))
        {
            usersQuery = usersQuery.Where(u => 
                u.Email!.Contains(search) || 
                u.UserName!.Contains(search));
        }

        var users = await usersQuery.ToListAsync();
        var userViewModels = new List<UserManagementViewModel>();

        foreach (var user in users)
        {
            var isLockedOut = await _userManager.IsLockedOutAsync(user);
            
            // Apply status filter
            if (status == "locked" && !isLockedOut) continue;
            if (status == "active" && isLockedOut) continue;

            var profile = await _context.UserProfiles
                .FirstOrDefaultAsync(p => p.UserId == user.Id);

            userViewModels.Add(new UserManagementViewModel
            {
                Id = user.Id,
                Email = user.Email ?? "",
                FullName = profile?.FullName,
                IsLockedOut = isLockedOut,
                LockoutEnd = await _userManager.GetLockoutEndDateAsync(user),
                AccessFailedCount = await _userManager.GetAccessFailedCountAsync(user),
                CreatedAt = user.CreatedAt,
                LastLoginAt = user.LastLoginAt,
                Roles = await _userManager.GetRolesAsync(user)
            });
        }

        var viewModel = new UserListViewModel
        {
            Users = userViewModels.OrderByDescending(u => u.IsLockedOut)
                                  .ThenBy(u => u.Email)
                                  .ToList(),
            TotalUsers = await _userManager.Users.CountAsync(),
            LockedOutUsers = userViewModels.Count(u => u.IsLockedOut),
            SearchTerm = search,
            StatusFilter = status
        };

        return View(viewModel);
    }

    /// <summary>
    /// Unlock a locked user account (Admin only)
    /// </summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> UnlockUser(string userId)
    {
        if (string.IsNullOrEmpty(userId))
        {
            TempData["Error"] = "Invalid user ID";
            return RedirectToAction(nameof(Users));
        }

        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            TempData["Error"] = "User not found";
            return RedirectToAction(nameof(Users));
        }

        // Reset lockout end date
        var result = await _userManager.SetLockoutEndDateAsync(user, null);
        
        if (result.Succeeded)
        {
            // Also reset failed access count
            await _userManager.ResetAccessFailedCountAsync(user);
            
            _logger.LogInformation(
                "Admin {AdminEmail} unlocked user {UserEmail}", 
                User.Identity?.Name, 
                user.Email);
            
            TempData["Success"] = $"Successfully unlocked account for {user.Email}";
        }
        else
        {
            _logger.LogError(
                "Failed to unlock user {UserEmail}: {Errors}", 
                user.Email, 
                string.Join(", ", result.Errors.Select(e => e.Description)));
            
            TempData["Error"] = "Failed to unlock user account";
        }

        return RedirectToAction(nameof(Users));
    }

    /// <summary>
    /// Manually lock a user account (Admin only)
    /// </summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> LockUser(string userId, int durationMinutes = 30)
    {
        if (string.IsNullOrEmpty(userId))
        {
            TempData["Error"] = "Invalid user ID";
            return RedirectToAction(nameof(Users));
        }

        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            TempData["Error"] = "User not found";
            return RedirectToAction(nameof(Users));
        }

        // Don't allow locking your own account
        var currentUserId = _userManager.GetUserId(User);
        if (userId == currentUserId)
        {
            TempData["Error"] = "You cannot lock your own account";
            return RedirectToAction(nameof(Users));
        }

        // Set lockout end date
        var lockoutEnd = DateTimeOffset.UtcNow.AddMinutes(durationMinutes);
        var result = await _userManager.SetLockoutEndDateAsync(user, lockoutEnd);
        
        if (result.Succeeded)
        {
            _logger.LogWarning(
                "Admin {AdminEmail} locked user {UserEmail} for {Minutes} minutes", 
                User.Identity?.Name, 
                user.Email,
                durationMinutes);
            
            TempData["Success"] = $"Successfully locked account for {user.Email} for {durationMinutes} minutes";
        }
        else
        {
            TempData["Error"] = "Failed to lock user account";
        }

        return RedirectToAction(nameof(Users));
    }

    /// <summary>
    /// View user details
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> UserDetails(string userId)
    {
        if (string.IsNullOrEmpty(userId))
        {
            return NotFound();
        }

        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            return NotFound();
        }

        var profile = await _context.UserProfiles
            .FirstOrDefaultAsync(p => p.UserId == user.Id);

        var viewModel = new UserManagementViewModel
        {
            Id = user.Id,
            Email = user.Email ?? "",
            FullName = profile?.FullName,
            IsLockedOut = await _userManager.IsLockedOutAsync(user),
            LockoutEnd = await _userManager.GetLockoutEndDateAsync(user),
            AccessFailedCount = await _userManager.GetAccessFailedCountAsync(user),
            CreatedAt = user.CreatedAt,
            LastLoginAt = user.LastLoginAt,
            Roles = await _userManager.GetRolesAsync(user)
        };

        return View(viewModel);
    }

    #region Audit Logs

    /// <summary>
    /// View audit logs with filtering
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> AuditLogs(
        string? searchEmail,
        string? actionFilter,
        string? statusFilter,
        DateTime? startDate,
        DateTime? endDate,
        int page = 1)
    {
        const int pageSize = 50;

        var query = _context.AuditLogs.AsQueryable();

        // Apply filters
        if (!string.IsNullOrEmpty(searchEmail))
        {
            // Find user IDs matching the email
            var matchingUserIds = await _userManager.Users
                .Where(u => u.Email!.Contains(searchEmail))
                .Select(u => u.Id)
                .ToListAsync();
            
            query = query.Where(a => matchingUserIds.Contains(a.UserId) || a.UserId.Contains(searchEmail));
        }

        if (!string.IsNullOrEmpty(actionFilter))
        {
            query = query.Where(a => a.Action == actionFilter);
        }

        if (!string.IsNullOrEmpty(statusFilter))
        {
            var successFilter = statusFilter == "success";
            query = query.Where(a => a.Success == successFilter);
        }

        if (startDate.HasValue)
        {
            var start = startDate.Value.Date;
            query = query.Where(a => a.Timestamp >= start);
        }

        if (endDate.HasValue)
        {
            var end = endDate.Value.Date.AddDays(1);
            query = query.Where(a => a.Timestamp < end);
        }

        // Get total count for pagination
        var totalRecords = await query.CountAsync();
        var totalPages = (int)Math.Ceiling(totalRecords / (double)pageSize);

        // Get paginated results
        var logs = await query
            .OrderByDescending(a => a.Timestamp)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync();

        // Build view models with user emails
        var logViewModels = new List<AuditLogViewModel>();
        var userCache = new Dictionary<string, string?>(); // Cache user emails

        foreach (var log in logs)
        {
            string? userEmail = null;
            
            if (!userCache.TryGetValue(log.UserId, out userEmail))
            {
                var user = await _userManager.FindByIdAsync(log.UserId);
                userEmail = user?.Email;
                userCache[log.UserId] = userEmail;
            }

            logViewModels.Add(new AuditLogViewModel
            {
                Id = log.Id,
                UserId = log.UserId,
                UserEmail = userEmail ?? log.UserId,
                Action = log.Action,
                Details = log.Details,
                IpAddress = log.IpAddress,
                UserAgent = log.UserAgent,
                Success = log.Success,
                Timestamp = log.Timestamp
            });
        }

        var viewModel = new AuditLogListViewModel
        {
            Logs = logViewModels,
            SearchEmail = searchEmail,
            ActionFilter = actionFilter,
            StatusFilter = statusFilter,
            StartDate = startDate,
            EndDate = endDate,
            CurrentPage = page,
            TotalPages = totalPages,
            TotalRecords = totalRecords,
            PageSize = pageSize
        };

        return View(viewModel);
    }

    /// <summary>
    /// Export audit logs to CSV
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> ExportAuditLogs(
        string? searchEmail,
        string? actionFilter,
        string? statusFilter,
        DateTime? startDate,
        DateTime? endDate)
    {
        var query = _context.AuditLogs.AsQueryable();

        // Apply same filters as the list view
        if (!string.IsNullOrEmpty(searchEmail))
        {
            var matchingUserIds = await _userManager.Users
                .Where(u => u.Email!.Contains(searchEmail))
                .Select(u => u.Id)
                .ToListAsync();
            
            query = query.Where(a => matchingUserIds.Contains(a.UserId) || a.UserId.Contains(searchEmail));
        }

        if (!string.IsNullOrEmpty(actionFilter))
        {
            query = query.Where(a => a.Action == actionFilter);
        }

        if (!string.IsNullOrEmpty(statusFilter))
        {
            var successFilter = statusFilter == "success";
            query = query.Where(a => a.Success == successFilter);
        }

        if (startDate.HasValue)
        {
            query = query.Where(a => a.Timestamp >= startDate.Value.Date);
        }

        if (endDate.HasValue)
        {
            query = query.Where(a => a.Timestamp < endDate.Value.Date.AddDays(1));
        }

        var logs = await query
            .OrderByDescending(a => a.Timestamp)
            .Take(10000) // Limit export to 10k records
            .ToListAsync();

        // Build CSV
        var csv = new System.Text.StringBuilder();
        csv.AppendLine("Timestamp,User ID,Action,Success,Details,IP Address,User Agent");

        foreach (var log in logs)
        {
            var user = await _userManager.FindByIdAsync(log.UserId);
            var userEmail = user?.Email ?? log.UserId;
            
            csv.AppendLine($"\"{log.Timestamp:yyyy-MM-dd HH:mm:ss}\",\"{userEmail}\",\"{log.Action}\",\"{log.Success}\",\"{EscapeCsv(log.Details)}\",\"{log.IpAddress}\",\"{EscapeCsv(log.UserAgent)}\"");
        }

        var fileName = $"audit_logs_{DateTime.Now:yyyyMMdd_HHmmss}.csv";
        return File(System.Text.Encoding.UTF8.GetBytes(csv.ToString()), "text/csv", fileName);
    }

    private static string EscapeCsv(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.Replace("\"", "\"\"");
    }

    #endregion
}

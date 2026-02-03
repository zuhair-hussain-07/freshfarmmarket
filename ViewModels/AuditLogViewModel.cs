using FreshFarmMarket.Models;

namespace FreshFarmMarket.ViewModels;

public class AuditLogViewModel
{
    public int Id { get; set; }
    public string UserId { get; set; } = string.Empty;
    public string? UserEmail { get; set; }
    public string Action { get; set; } = string.Empty;
    public string? Details { get; set; }
    public string? IpAddress { get; set; }
    public string? UserAgent { get; set; }
    public bool Success { get; set; }
    public DateTime Timestamp { get; set; }

    // Formatting helpers
    public string StatusBadgeClass => Success ? "bg-success" : "bg-danger";
    public string StatusText => Success ? "Success" : "Failed";
    
    public string ActionBadgeClass => Action switch
    {
        AuditActions.Login => "bg-primary",
        AuditActions.LoginFailed => "bg-danger",
        AuditActions.Logout => "bg-secondary",
        AuditActions.Register => "bg-success",
        AuditActions.TwoFactorSent => "bg-info",
        AuditActions.TwoFactorSuccess => "bg-success",
        AuditActions.TwoFactorFailed => "bg-warning",
        AuditActions.TwoFactorResend => "bg-info",
        AuditActions.AccountLocked => "bg-danger",
        AuditActions.AccountUnlocked => "bg-success",
        AuditActions.PasswordChanged => "bg-warning",
        AuditActions.PasswordResetRequested => "bg-warning",
        AuditActions.PasswordReset => "bg-warning",
        _ => "bg-secondary"
    };
}

public class AuditLogListViewModel
{
    public List<AuditLogViewModel> Logs { get; set; } = new();
    
    // Filter parameters
    public string? SearchEmail { get; set; }
    public string? ActionFilter { get; set; }
    public string? StatusFilter { get; set; }
    public DateTime? StartDate { get; set; }
    public DateTime? EndDate { get; set; }
    
    // Pagination
    public int CurrentPage { get; set; } = 1;
    public int TotalPages { get; set; }
    public int TotalRecords { get; set; }
    public int PageSize { get; set; } = 50;
    
    // Available filter options
    public List<string> AvailableActions { get; set; } = new()
    {
        AuditActions.Login,
        AuditActions.LoginFailed,
        AuditActions.Logout,
        AuditActions.Register,
        AuditActions.TwoFactorSent,
        AuditActions.TwoFactorSuccess,
        AuditActions.TwoFactorFailed,
        AuditActions.TwoFactorResend,
        AuditActions.AccountLocked,
        AuditActions.AccountUnlocked,
        AuditActions.PasswordChanged,
        AuditActions.PasswordResetRequested,
        AuditActions.PasswordReset
    };
}

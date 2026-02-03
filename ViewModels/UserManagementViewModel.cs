namespace FreshFarmMarket.ViewModels;

/// <summary>
/// ViewModel for displaying user information in admin panel
/// </summary>
public class UserManagementViewModel
{
    public string Id { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string? FullName { get; set; }
    public bool IsLockedOut { get; set; }
    public DateTimeOffset? LockoutEnd { get; set; }
    public int AccessFailedCount { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime? LastLoginAt { get; set; }
    public IList<string> Roles { get; set; } = new List<string>();

    public string LockoutStatus => IsLockedOut 
        ? $"Locked until {LockoutEnd?.LocalDateTime:g}" 
        : "Active";

    public string RolesDisplay => Roles.Any() 
        ? string.Join(", ", Roles) 
        : "No roles";
}

/// <summary>
/// ViewModel for the user list in admin panel
/// </summary>
public class UserListViewModel
{
    public List<UserManagementViewModel> Users { get; set; } = new();
    public int TotalUsers { get; set; }
    public int LockedOutUsers { get; set; }
    public string? SearchTerm { get; set; }
    public string? StatusFilter { get; set; }
}

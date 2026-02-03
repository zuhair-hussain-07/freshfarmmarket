using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using FreshFarmMarket.Data;
using FreshFarmMarket.Models;
using FreshFarmMarket.Services;
using FreshFarmMarket.ViewModels;

namespace FreshFarmMarket.Controllers;

public class HomeController : Controller
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ApplicationDbContext _context;
    private readonly IEncryptionService _encryptionService;

    public HomeController(
        UserManager<ApplicationUser> userManager,
        ApplicationDbContext context,
        IEncryptionService encryptionService)
    {
        _userManager = userManager;
        _context = context;
        _encryptionService = encryptionService;
    }

    public async Task<IActionResult> Index()
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            var user = await _userManager.GetUserAsync(User);
            if (user != null)
            {
                var profile = await _context.UserProfiles
                    .FirstOrDefaultAsync(p => p.UserId == user.Id);

                if (profile != null)
                {
                    // Decrypt credit card and mask it for display
                    string? decryptedCard = null;
                    try
                    {
                        decryptedCard = _encryptionService.Decrypt(profile.CreditCardEncrypted ?? "");
                    }
                    catch
                    {
                        // If decryption fails, show unavailable
                        decryptedCard = null;
                    }

                    var viewModel = new UserProfileViewModel
                    {
                        FullName = profile.FullName,
                        Email = user.Email ?? "",
                        Gender = profile.Gender,
                        MobileNumber = profile.MobileNumber,
                        DeliveryAddress = profile.DeliveryAddress,
                        AboutMe = profile.AboutMe,
                        PhotoUrl = UserProfileViewModel.GetPhotoUrl(profile.PhotoPath), // Secure URL via FileController
                        CreditCardMasked = UserProfileViewModel.MaskCreditCard(decryptedCard),
                        CreditCardFull = UserProfileViewModel.FormatCreditCard(decryptedCard),
                        MemberSince = user.CreatedAt,
                        LastLogin = user.LastLoginAt
                    };

                    return View(viewModel);
                }
            }
        }

        return View();
    }

    public IActionResult Privacy()
    {
        return View();
    }
}

using Microsoft.AspNetCore.Mvc;
using FreshFarmMarket.Services;

namespace FreshFarmMarket.Controllers;

/// <summary>
/// Securely serves uploaded files that are stored outside wwwroot
/// Validates file access and prevents unauthorized access
/// </summary>
public class FileController : Controller
{
    private readonly IFileUploadService _fileUploadService;
    private readonly ILogger<FileController> _logger;

    public FileController(IFileUploadService fileUploadService, ILogger<FileController> logger)
    {
        _fileUploadService = fileUploadService;
        _logger = logger;
    }

    /// <summary>
    /// Serves a photo securely by file ID
    /// Route: /File/Photo/{id}
    /// </summary>
    [HttpGet]
    [Route("File/Photo/{id}")]
    [ResponseCache(Duration = 3600, Location = ResponseCacheLocation.Client)] // Cache for 1 hour, client only
    public IActionResult Photo(string id)
    {
        if (string.IsNullOrEmpty(id))
        {
            return NotFound();
        }

        // Validate and get file path
        var filePath = _fileUploadService.GetPhotoPath(id);
        
        if (filePath == null)
        {
            _logger.LogWarning("Photo not found: {FileId}", id);
            return NotFound();
        }

        try
        {
            // Read file and return with proper content type
            var fileBytes = System.IO.File.ReadAllBytes(filePath);
            
            // Set security headers
            Response.Headers["X-Content-Type-Options"] = "nosniff";
            Response.Headers["Content-Disposition"] = "inline"; // Don't allow download with different name
            
            return File(fileBytes, "image/jpeg");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error serving photo: {FileId}", id);
            return NotFound();
        }
    }

    /// <summary>
    /// Returns a placeholder image for missing photos
    /// </summary>
    [HttpGet]
    [Route("File/Placeholder")]
    [ResponseCache(Duration = 86400, Location = ResponseCacheLocation.Any)] // Cache for 24 hours
    public IActionResult Placeholder()
    {
        // Return a simple SVG placeholder
        var svg = @"<svg xmlns=""http://www.w3.org/2000/svg"" width=""150"" height=""150"" viewBox=""0 0 150 150"">
            <rect width=""150"" height=""150"" fill=""#6c757d""/>
            <text x=""50%"" y=""50%"" dominant-baseline=""middle"" text-anchor=""middle"" fill=""white"" font-family=""Arial"" font-size=""48"">?</text>
        </svg>";
        
        return Content(svg, "image/svg+xml");
    }
}

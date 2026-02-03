using System.Security.Cryptography;

namespace FreshFarmMarket.Services;

/// <summary>
/// Service for handling secure file uploads
/// Validates file type, size, and stores files safely OUTSIDE wwwroot
/// </summary>
public interface IFileUploadService
{
    Task<(bool Success, string? FileId, string? ErrorMessage)> UploadPhotoAsync(IFormFile file, string userId);
    bool DeletePhoto(string fileId);
    string? GetPhotoPath(string fileId);
    bool PhotoExists(string fileId);
}

public class FileUploadService : IFileUploadService
{
    private readonly IWebHostEnvironment _environment;
    private readonly ILogger<FileUploadService> _logger;
    private readonly string _uploadPath;
    
    // Allowed file extensions (only .jpg/.jpeg)
    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase) 
    { 
        ".jpg", ".jpeg" 
    };
    
    // Allowed MIME types
    private static readonly HashSet<string> AllowedMimeTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "image/jpeg"
    };
    
    // JPEG file signatures (magic bytes)
    // Standard JPEG: FF D8 FF E0 (JFIF) or FF D8 FF E1 (EXIF) or FF D8 FF DB
    private static readonly byte[][] JpegSignatures = 
    {
        new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 }, // JFIF
        new byte[] { 0xFF, 0xD8, 0xFF, 0xE1 }, // EXIF
        new byte[] { 0xFF, 0xD8, 0xFF, 0xE2 }, // ICC
        new byte[] { 0xFF, 0xD8, 0xFF, 0xE3 }, // JIF
        new byte[] { 0xFF, 0xD8, 0xFF, 0xE8 }, // SPIFF
        new byte[] { 0xFF, 0xD8, 0xFF, 0xDB }, // Raw JPEG
        new byte[] { 0xFF, 0xD8, 0xFF, 0xEE }, // Adobe
    };
    
    // Maximum file size (2MB)
    private const long MaxFileSize = 2 * 1024 * 1024;
    
    // Minimum file size (prevent empty/tiny files)
    private const long MinFileSize = 1024; // 1KB minimum

    public FileUploadService(IWebHostEnvironment environment, ILogger<FileUploadService> logger, IConfiguration configuration)
    {
        _environment = environment;
        _logger = logger;
        
        // Store uploads OUTSIDE wwwroot for security
        // Files are served through a controller, not directly
        _uploadPath = configuration["FileUpload:Path"] 
            ?? Path.Combine(_environment.ContentRootPath, "SecureUploads", "Photos");
        
        // Ensure directory exists
        if (!Directory.Exists(_uploadPath))
        {
            Directory.CreateDirectory(_uploadPath);
        }
    }

    public async Task<(bool Success, string? FileId, string? ErrorMessage)> UploadPhotoAsync(IFormFile file, string userId)
    {
        try
        {
            // 1. Validate file exists
            if (file == null || file.Length == 0)
            {
                return (false, null, "No file uploaded");
            }

            // 2. Validate file size (min and max)
            if (file.Length < MinFileSize)
            {
                return (false, null, "File is too small. Minimum size is 1KB");
            }
            
            if (file.Length > MaxFileSize)
            {
                return (false, null, "File size exceeds 2MB limit");
            }

            // 3. Validate extension (get from filename, sanitize)
            var originalFileName = Path.GetFileName(file.FileName); // Prevent path traversal in filename
            var extension = Path.GetExtension(originalFileName).ToLowerInvariant();
            
            if (string.IsNullOrEmpty(extension) || !AllowedExtensions.Contains(extension))
            {
                _logger.LogWarning("Invalid file extension attempt: {Extension} by user {UserId}", extension, userId);
                return (false, null, "Only JPG/JPEG files are allowed");
            }

            // 4. Validate MIME type (Content-Type header)
            var mimeType = file.ContentType?.ToLowerInvariant() ?? string.Empty;
            if (!AllowedMimeTypes.Contains(mimeType))
            {
                _logger.LogWarning("Invalid MIME type attempt: {MimeType} by user {UserId}", mimeType, userId);
                return (false, null, "Invalid file type. Only JPEG images are allowed");
            }

            // 5. Validate file signature (magic bytes) - CRITICAL for security
            var signatureValidation = await ValidateFileSignatureAsync(file);
            if (!signatureValidation.IsValid)
            {
                _logger.LogWarning("Invalid file signature attempt by user {UserId}: {Reason}", userId, signatureValidation.Reason);
                return (false, null, signatureValidation.Reason);
            }

            // 6. Generate secure random filename (prevents enumeration and overwrites)
            var fileId = GenerateSecureFileId();
            var secureFileName = $"{fileId}.jpg"; // Always use .jpg regardless of input
            
            // 7. Build safe file path (prevent path traversal)
            var filePath = Path.Combine(_uploadPath, secureFileName);
            
            // Double-check path is within upload directory (defense in depth)
            var fullPath = Path.GetFullPath(filePath);
            var uploadFullPath = Path.GetFullPath(_uploadPath);
            if (!fullPath.StartsWith(uploadFullPath, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogError("Path traversal attempt detected for user {UserId}", userId);
                return (false, null, "Invalid file path");
            }

            // 8. Check if file already exists (shouldn't with GUID, but defense in depth)
            if (File.Exists(filePath))
            {
                _logger.LogWarning("File collision detected: {FileId}", fileId);
                return (false, null, "Please try uploading again");
            }

            // 9. Save file with restricted permissions
            await using (var stream = new FileStream(filePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                await file.CopyToAsync(stream);
            }

            // 10. Verify saved file is still valid JPEG (post-save validation)
            if (!await VerifySavedFileAsync(filePath))
            {
                // Delete invalid file
                try { File.Delete(filePath); } catch { }
                _logger.LogWarning("Post-save validation failed for user {UserId}", userId);
                return (false, null, "File validation failed. Please try a different image");
            }

            _logger.LogInformation("Photo uploaded successfully for user {UserId}: {FileId}", userId, fileId);
            
            return (true, fileId, null);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error uploading photo for user {UserId}", userId);
            return (false, null, "An error occurred while uploading the file");
        }
    }

    public bool DeletePhoto(string fileId)
    {
        try
        {
            if (string.IsNullOrEmpty(fileId) || !IsValidFileId(fileId))
                return false;

            var filePath = GetPhotoPath(fileId);
            if (filePath == null)
                return false;
            
            if (File.Exists(filePath))
            {
                File.Delete(filePath);
                _logger.LogInformation("Photo deleted: {FileId}", fileId);
                return true;
            }
            
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error deleting photo: {FileId}", fileId);
            return false;
        }
    }

    public string? GetPhotoPath(string fileId)
    {
        if (string.IsNullOrEmpty(fileId) || !IsValidFileId(fileId))
            return null;
            
        var filePath = Path.Combine(_uploadPath, $"{fileId}.jpg");
        var fullPath = Path.GetFullPath(filePath);
        var uploadFullPath = Path.GetFullPath(_uploadPath);
        
        // Verify path is within upload directory
        if (!fullPath.StartsWith(uploadFullPath, StringComparison.OrdinalIgnoreCase))
            return null;
            
        return File.Exists(fullPath) ? fullPath : null;
    }

    public bool PhotoExists(string fileId)
    {
        return GetPhotoPath(fileId) != null;
    }

    private static string GenerateSecureFileId()
    {
        // Use cryptographically secure random bytes + timestamp for uniqueness
        var randomBytes = RandomNumberGenerator.GetBytes(16);
        var timestamp = DateTime.UtcNow.Ticks;
        var combined = $"{timestamp:X}-{Convert.ToHexString(randomBytes)}";
        return combined.ToLowerInvariant();
    }

    private static bool IsValidFileId(string fileId)
    {
        // FileId format: hex timestamp - 32 hex chars
        // Only allow alphanumeric and hyphen to prevent path traversal
        return !string.IsNullOrEmpty(fileId) 
            && fileId.Length <= 64 
            && fileId.All(c => char.IsLetterOrDigit(c) || c == '-');
    }

    private static async Task<(bool IsValid, string Reason)> ValidateFileSignatureAsync(IFormFile file)
    {
        try
        {
            using var stream = file.OpenReadStream();
            var headerBytes = new byte[12]; // Read enough bytes for signature check
            var bytesRead = await stream.ReadAsync(headerBytes.AsMemory(0, 12));
            
            if (bytesRead < 4)
                return (false, "File is too small to be a valid image");

            // Check against known JPEG signatures
            foreach (var signature in JpegSignatures)
            {
                if (headerBytes.Take(signature.Length).SequenceEqual(signature))
                {
                    return (true, string.Empty);
                }
            }

            // Also accept FF D8 FF as generic JPEG start
            if (headerBytes[0] == 0xFF && headerBytes[1] == 0xD8 && headerBytes[2] == 0xFF)
            {
                return (true, string.Empty);
            }

            return (false, "File content does not match JPEG format");
        }
        catch
        {
            return (false, "Unable to read file content");
        }
    }

    private static async Task<bool> VerifySavedFileAsync(string filePath)
    {
        try
        {
            await using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            var headerBytes = new byte[4];
            var bytesRead = await stream.ReadAsync(headerBytes.AsMemory(0, 4));
            
            if (bytesRead < 3)
                return false;

            // Verify JPEG signature
            return headerBytes[0] == 0xFF && headerBytes[1] == 0xD8 && headerBytes[2] == 0xFF;
        }
        catch
        {
            return false;
        }
    }
}

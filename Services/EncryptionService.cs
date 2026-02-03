using System.Security.Cryptography;
using System.Text;

namespace FreshFarmMarket.Services;

/// <summary>
/// Service for encrypting/decrypting sensitive data (e.g., credit card numbers)
/// Uses AES-256 encryption with keys from configuration
/// </summary>
public interface IEncryptionService
{
    string Encrypt(string plainText);
    string Decrypt(string cipherText);
}

public class EncryptionService : IEncryptionService
{
    private readonly byte[] _key;
    private readonly byte[] _iv;

    public EncryptionService(IConfiguration configuration)
    {
        // Keys can be from: .env file, user-secrets, or environment variables, NOT in appsettings.json
        var keyBase64 = configuration["Encryption:Key"] 
            ?? Environment.GetEnvironmentVariable("ENCRYPTION_KEY")
            ?? throw new InvalidOperationException("Encryption key not configured. Set ENCRYPTION_KEY in .env file or environment variables.");
        var ivBase64 = configuration["Encryption:IV"] 
            ?? Environment.GetEnvironmentVariable("ENCRYPTION_IV")
            ?? throw new InvalidOperationException("Encryption IV not configured. Set ENCRYPTION_IV in .env file or environment variables.");

        _key = Convert.FromBase64String(keyBase64);
        _iv = Convert.FromBase64String(ivBase64);

        // Validate key size (AES-256 requires 32 bytes)
        if (_key.Length != 32)
            throw new InvalidOperationException("Encryption key must be 256 bits (32 bytes)");
        if (_iv.Length != 16)
            throw new InvalidOperationException("Encryption IV must be 128 bits (16 bytes)");
    }

    public string Encrypt(string plainText)
    {
        if (string.IsNullOrEmpty(plainText))
            return string.Empty;

        using var aes = Aes.Create();
        aes.Key = _key;
        aes.IV = _iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        using var encryptor = aes.CreateEncryptor();
        var plainBytes = Encoding.UTF8.GetBytes(plainText);
        var cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
        
        return Convert.ToBase64String(cipherBytes);
    }

    public string Decrypt(string cipherText)
    {
        if (string.IsNullOrEmpty(cipherText))
            return string.Empty;

        using var aes = Aes.Create();
        aes.Key = _key;
        aes.IV = _iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        using var decryptor = aes.CreateDecryptor();
        var cipherBytes = Convert.FromBase64String(cipherText);
        var plainBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
        
        return Encoding.UTF8.GetString(plainBytes);
    }

    /// <summary>
    /// Helper method to generate new encryption keys (run once during setup)
    /// </summary>
    public static (string Key, string IV) GenerateKeys()
    {
        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.GenerateKey();
        aes.GenerateIV();
        
        return (Convert.ToBase64String(aes.Key), Convert.ToBase64String(aes.IV));
    }
}

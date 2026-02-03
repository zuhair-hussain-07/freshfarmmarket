// Generate Encryption Keys Helper
// Run this file once to generate your encryption keys
// Usage: dotnet script GenerateEncryptionKeys.csx

using System;
using System.Security.Cryptography;

Console.WriteLine("===========================================");
Console.WriteLine("Fresh Farm Market - Encryption Key Generator");
Console.WriteLine("===========================================\n");

using var aes = Aes.Create();
aes.KeySize = 256;
aes.GenerateKey();
aes.GenerateIV();

var key = Convert.ToBase64String(aes.Key);
var iv = Convert.ToBase64String(aes.IV);

Console.WriteLine("Copy these values to your .env file:\n");
Console.WriteLine($"ENCRYPTION_KEY={key}");
Console.WriteLine($"ENCRYPTION_IV={iv}\n");

Console.WriteLine("===========================================");
Console.WriteLine("Keep these values SECRET!");
Console.WriteLine("Do NOT commit them to version control!");
Console.WriteLine("===========================================");

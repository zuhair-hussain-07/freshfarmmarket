# Fresh Farm Market - Environment Setup

## Quick Start

### 1. Install Dependencies
```bash
dotnet restore
```

### 2. Setup Environment Variables

Copy the `.env.example` file to `.env`:
```bash
cp .env.example .env
```

Then edit `.env` and fill in your actual values:

```env
# Required: Generate encryption keys first!
ENCRYPTION_KEY=your-generated-key-here
ENCRYPTION_IV=your-generated-iv-here

# Required: Your SendGrid API key
SENDGRID_APIKEY=your-sendgrid-api-key
SENDGRID_FROMEMAIL=your-email@example.com

# Required: Your reCAPTCHA keys
RECAPTCHA_SITEKEY=your-site-key
RECAPTCHA_SECRETKEY=your-secret-key

# Required: Admin account credentials
ADMINUSER_EMAIL=admin@example.com
ADMINUSER_PASSWORD=YourSecurePassword123!
```

### 3. Generate Encryption Keys

Run this PowerShell command to generate secure keys:

```powershell
dotnet run --project .\GenerateKeys.csx
```

Or add this temporary code to `Program.cs` before `var builder = ...`:

```csharp
// TEMPORARY: Generate keys (remove after first run)
var (key, iv) = FreshFarmMarket.Services.EncryptionService.GenerateKeys();
Console.WriteLine($"ENCRYPTION_KEY={key}");
Console.WriteLine($"ENCRYPTION_IV={iv}");
Environment.Exit(0);
```

Run once, copy the keys to `.env`, then remove the code.

### 4. Setup Database

```bash
dotnet ef database update
```

### 5. Run Application

```bash
dotnet run
```

Or press F5 in Visual Studio.

## Production Deployment

For production, use proper secret management:

### Azure
- Use Azure Key Vault
- Set environment variables in App Service Configuration

### AWS
- Use AWS Secrets Manager
- Set environment variables in Elastic Beanstalk or Lambda

### Docker
```bash
docker run -e ENCRYPTION_KEY=xxx -e SENDGRID_APIKEY=yyy ...
```

## Security Notes

- ✅ `.env` is in `.gitignore` - never commit it!
- ✅ Use `.env.example` as a template for teammates
- ✅ Regenerate all keys for production
- ✅ Use strong passwords for admin accounts
- ✅ Enable HTTPS in production

## Troubleshooting

### "Encryption key not configured"
- Make sure `.env` file exists in project root
- Check that keys are properly set in `.env`
- Restart the application after changing `.env`

### "SendGrid API key not configured"
- Get API key from https://sendgrid.com/
- Verify sender email in SendGrid dashboard
- Add key to `.env` file

### Database not found
Run: `dotnet ef database update`

## Environment Variables Reference

| Variable | Description | Required | Example |
|----------|-------------|----------|---------|
| `ENCRYPTION_KEY` | AES-256 encryption key (base64) | Yes | `dGVzdGtleTE...` |
| `ENCRYPTION_IV` | AES initialization vector (base64) | Yes | `aXZfdGVzdA...` |
| `SENDGRID_APIKEY` | SendGrid API key | Yes | `SG.xxxxx` |
| `SENDGRID_FROMEMAIL` | Verified sender email | Yes | `noreply@example.com` |
| `SENDGRID_FROMNAME` | Sender display name | No | `Fresh Farm Market` |
| `RECAPTCHA_SITEKEY` | reCAPTCHA site key (public) | Yes | `6LfStlQs...` |
| `RECAPTCHA_SECRETKEY` | reCAPTCHA secret key | Yes | `6LfStlQs...` |
| `ADMINUSER_EMAIL` | Default admin email | Yes | `admin@example.com` |
| `ADMINUSER_PASSWORD` | Default admin password | Yes | `SecurePass123!` |

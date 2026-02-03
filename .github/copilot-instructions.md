# Copilot Instructions — IT2163 Application Security Practical (Fresh Farm Market, IT2163-04)

You are helping me build an Application Security practical assignment project for Nanyang Polytechnic (Module IT2163). The scenario is "Fresh Farm Market" membership registration & login web app. This must be built securely and include required and advanced security features.

## Tech Stack / Architecture
- ASP.NET Core MVC (NOT Razor Pages)
- ASP.NET Core Identity for authentication/authorization
- Entity Framework Core + SQLite
- Bootstrap for UI (simple, consistent styling)
- Serilog optional; built-in ILogger acceptable
- GitHub repo with security scanning enabled (CodeQL / Dependabot as applicable)

## Key Requirements (must implement)
### Registration form fields (Fresh Farm Market)
- Full Name
- Credit Card Number (store encrypted in DB)
- Gender
- Mobile Number
- Delivery Address
- Email Address (must be UNIQUE)
- Password + Confirm Password (strong password policy)
- Photo upload (JPG only)
- About Me (allow special characters)

### Authentication & Account Security
- ASP.NET Identity login/logout
- Account lockout after 3 failed attempts
- reCAPTCHA v3 on login and/or registration (verify token server-side)
- 2FA (email OTP preferred)
- Session security: secure cookies, reasonable timeout, logout clears auth/session

### Cryptography & Sensitive Data
- Password hashing handled by Identity
- Credit card MUST be encrypted at rest (reversible encryption)
- Keys must NOT be hard-coded; use appsettings + user-secrets/environment variables

### Secure Coding / Vulnerability Protection
- SQL Injection protection: use EF Core; avoid string concatenation in queries
- XSS protection: output encode; avoid rendering raw HTML; sanitize if needed
- CSRF protection: anti-forgery tokens for all POST forms; validate server-side
- Strong input validation (server-side always; client-side optional for UX)
- Secure file upload (only .jpg; validate MIME + signature if possible; limit size; store safely)

### Error Handling
- No stack traces to user
- Custom error pages for 404 and 403
- Global exception handling with user-friendly messages + internal logging

### Auditing / Logging
- Create an AuditLog table and log security-relevant events:
  - registration, login success/fail, lockout, logout
  - password change/reset, 2FA success/fail
  - profile updates
- Admin-only page to view audit logs

## Advanced Features (implement ALL)
- Password history: prevent reusing last 2 passwords
- Password change feature (authenticated user)
- Password reset (email token flow)
- Min password age (prevent immediate repeated changes) + max password age (force change after X days)
- Automatic account recovery/unlock after lockout duration (or admin unlock)

## Role/Authorization
- Roles: Admin and Member
- Admin-only routes protected server-side with [Authorize(Roles="Admin")]

## Implementation Guidelines
- Use a clean folder structure: Controllers, Views, ViewModels, Services, Data, Models
- Prefer dependency injection for services: EncryptionService, AuditService, RecaptchaService, EmailService
- Keep secrets out of source control; never commit connection strings with credentials or encryption keys
- Use strong types and view models; do not bind sensitive fields directly to entity models
- Validate everything server-side; return ModelState errors back to views
- Use async EF Core calls where appropriate


## Output Format When Assisting
When I ask for a feature, respond with:
1) Short plan (steps)
2) Files to create/modify
3) Code changes
4) EF migrations commands
5) Quick test steps (manual)
6) Security notes (why this is safe)

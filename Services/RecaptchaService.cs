using System.Text.Json;
using System.Text.Json.Serialization;

namespace FreshFarmMarket.Services;

public interface IRecaptchaService
{
    Task<RecaptchaVerificationResult> VerifyTokenAsync(string token, string expectedAction);
}

public class RecaptchaService : IRecaptchaService
{
    private readonly HttpClient _httpClient;
    private readonly string _secretKey;
    private readonly ILogger<RecaptchaService> _logger;
    private const string VerifyUrl = "https://www.google.com/recaptcha/api/siteverify";
    private const double MinimumScore = 0.5; // Threshold score (0.0 = bot, 1.0 = human)

    public RecaptchaService(IConfiguration configuration, ILogger<RecaptchaService> logger)
    {
        _httpClient = new HttpClient();
        _secretKey = configuration["Recaptcha:SecretKey"] 
            ?? Environment.GetEnvironmentVariable("RECAPTCHA_SECRETKEY")
            ?? throw new InvalidOperationException("Recaptcha:SecretKey not configured. Set RECAPTCHA_SECRETKEY in .env file.");
        _logger = logger;
    }

    public async Task<RecaptchaVerificationResult> VerifyTokenAsync(string token, string expectedAction)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            _logger.LogWarning("reCAPTCHA token is empty or null");
            return new RecaptchaVerificationResult 
            { 
                Success = false, 
                ErrorMessage = "reCAPTCHA verification failed. Please try again." 
            };
        }

        try
        {
            var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                { "secret", _secretKey },
                { "response", token }
            });

            var response = await _httpClient.PostAsync(VerifyUrl, content);
            var json = await response.Content.ReadAsStringAsync();
            
            _logger.LogDebug("reCAPTCHA response: {Response}", json);

            var recaptchaResponse = JsonSerializer.Deserialize<RecaptchaResponse>(json);

            if (recaptchaResponse == null)
            {
                _logger.LogError("Failed to deserialize reCAPTCHA response");
                return new RecaptchaVerificationResult 
                { 
                    Success = false, 
                    ErrorMessage = "reCAPTCHA verification failed. Please try again." 
                };
            }

            // Check if verification was successful
            if (!recaptchaResponse.Success)
            {
                var errors = recaptchaResponse.ErrorCodes != null 
                    ? string.Join(", ", recaptchaResponse.ErrorCodes) 
                    : "Unknown error";
                _logger.LogWarning("reCAPTCHA verification failed: {Errors}", errors);
                return new RecaptchaVerificationResult 
                { 
                    Success = false, 
                    ErrorMessage = "reCAPTCHA verification failed. Please try again.",
                    Score = recaptchaResponse.Score
                };
            }

            // Verify the action matches what we expected
            if (!string.Equals(recaptchaResponse.Action, expectedAction, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning("reCAPTCHA action mismatch. Expected: {Expected}, Got: {Actual}", 
                    expectedAction, recaptchaResponse.Action);
                return new RecaptchaVerificationResult 
                { 
                    Success = false, 
                    ErrorMessage = "reCAPTCHA verification failed. Invalid action.",
                    Score = recaptchaResponse.Score
                };
            }

            // Check the score - lower scores indicate higher likelihood of bot
            if (recaptchaResponse.Score < MinimumScore)
            {
                _logger.LogWarning("reCAPTCHA score too low: {Score} (minimum: {MinScore})", 
                    recaptchaResponse.Score, MinimumScore);
                return new RecaptchaVerificationResult 
                { 
                    Success = false, 
                    ErrorMessage = "reCAPTCHA verification failed. Please try again.",
                    Score = recaptchaResponse.Score
                };
            }

            _logger.LogInformation("reCAPTCHA verification successful. Score: {Score}, Action: {Action}", 
                recaptchaResponse.Score, recaptchaResponse.Action);

            return new RecaptchaVerificationResult 
            { 
                Success = true, 
                Score = recaptchaResponse.Score 
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error verifying reCAPTCHA token");
            return new RecaptchaVerificationResult 
            { 
                Success = false, 
                ErrorMessage = "reCAPTCHA verification failed. Please try again." 
            };
        }
    }
}

public class RecaptchaVerificationResult
{
    public bool Success { get; set; }
    public double Score { get; set; }
    public string? ErrorMessage { get; set; }
}

public class RecaptchaResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; set; }

    [JsonPropertyName("score")]
    public double Score { get; set; }

    [JsonPropertyName("action")]
    public string? Action { get; set; }

    [JsonPropertyName("challenge_ts")]
    public string? ChallengeTimestamp { get; set; }

    [JsonPropertyName("hostname")]
    public string? Hostname { get; set; }

    [JsonPropertyName("error-codes")]
    public string[]? ErrorCodes { get; set; }
}

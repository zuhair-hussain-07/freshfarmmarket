namespace FreshFarmMarket.Models;

public class ErrorViewModel
{
    public string? RequestId { get; set; }
    public int StatusCode { get; set; }
    public string? Title { get; set; }
    public string? Message { get; set; }
    
    public bool ShowRequestId => !string.IsNullOrEmpty(RequestId);
    
    // User-friendly messages based on status code
    public static ErrorViewModel Create(int statusCode, string? requestId = null)
    {
        return statusCode switch
        {
            400 => new ErrorViewModel
            {
                StatusCode = 400,
                RequestId = requestId,
                Title = "Bad Request",
                Message = "The request could not be understood. Please check your input and try again."
            },
            401 => new ErrorViewModel
            {
                StatusCode = 401,
                RequestId = requestId,
                Title = "Unauthorized",
                Message = "You need to log in to access this resource."
            },
            403 => new ErrorViewModel
            {
                StatusCode = 403,
                RequestId = requestId,
                Title = "Access Denied",
                Message = "You don't have permission to access this resource. Contact an administrator if you believe this is an error."
            },
            404 => new ErrorViewModel
            {
                StatusCode = 404,
                RequestId = requestId,
                Title = "Page Not Found",
                Message = "The page you're looking for doesn't exist or has been moved."
            },
            408 => new ErrorViewModel
            {
                StatusCode = 408,
                RequestId = requestId,
                Title = "Request Timeout",
                Message = "The request took too long. Please try again."
            },
            429 => new ErrorViewModel
            {
                StatusCode = 429,
                RequestId = requestId,
                Title = "Too Many Requests",
                Message = "You've made too many requests. Please wait a moment and try again."
            },
            500 => new ErrorViewModel
            {
                StatusCode = 500,
                RequestId = requestId,
                Title = "Server Error",
                Message = "Something went wrong on our end. Our team has been notified and is working to fix it."
            },
            502 => new ErrorViewModel
            {
                StatusCode = 502,
                RequestId = requestId,
                Title = "Bad Gateway",
                Message = "We're having trouble connecting to our services. Please try again shortly."
            },
            503 => new ErrorViewModel
            {
                StatusCode = 503,
                RequestId = requestId,
                Title = "Service Unavailable",
                Message = "We're temporarily down for maintenance. Please check back soon."
            },
            _ => new ErrorViewModel
            {
                StatusCode = statusCode,
                RequestId = requestId,
                Title = "Error",
                Message = "An unexpected error occurred. Please try again later."
            }
        };
    }
}

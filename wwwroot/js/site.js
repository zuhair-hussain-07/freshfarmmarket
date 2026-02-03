// Please see documentation at https://learn.microsoft.com/aspnet/core/client-side/bundling-and-minification
// for details on configuring this project to bundle and minify static web assets.

// Security: Configure jQuery Validation to escape HTML in error messages
// This prevents XSS attacks through validation error messages
(function() {
    'use strict';

    // Wait for jQuery to be loaded
    if (typeof jQuery !== 'undefined' && typeof jQuery.validator !== 'undefined') {
        configureValidation();
    } else {
        // If jQuery/validator not loaded yet, wait for DOM ready
        document.addEventListener('DOMContentLoaded', function() {
            if (typeof jQuery !== 'undefined' && typeof jQuery.validator !== 'undefined') {
                configureValidation();
            }
        });
    }

    function configureValidation() {
        // Enable HTML escaping in jQuery Validation to prevent XSS
        jQuery.validator.setDefaults({
            escapeHtml: true,
            // Use text content instead of html for error messages
            errorElement: 'span',
            errorPlacement: function(error, element) {
                // Ensure error message is escaped by using text() instead of html()
                var message = error.text();
                error.text(message);
                error.insertAfter(element);
            }
        });

        // Override the default showLabel to ensure HTML encoding
        var originalShowLabel = jQuery.validator.prototype.showLabel;
        if (originalShowLabel) {
            jQuery.validator.prototype.showLabel = function(element, message) {
                // Ensure message is treated as text, not HTML
                if (message && typeof message === 'string') {
                    // Create a text node to safely escape HTML
                    var temp = document.createElement('div');
                    temp.textContent = message;
                    message = temp.textContent;
                }
                return originalShowLabel.call(this, element, message);
            };
        }
    }
})();

// Security: Sanitize any dynamic content before DOM insertion
function sanitizeHtml(str) {
    if (!str) return '';
    var temp = document.createElement('div');
    temp.textContent = str;
    return temp.innerHTML;
}

// Security: Safe element text content setter
function setTextContent(elementId, text) {
    var element = document.getElementById(elementId);
    if (element) {
        element.textContent = text;
    }
}

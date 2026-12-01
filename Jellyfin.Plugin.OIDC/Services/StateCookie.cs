using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;

namespace Jellyfin.Plugin.OIDC.Services;

/// <summary>
/// Binds a pending OIDC flow to the browser that started it. Start sets the cookie, the
/// callback requires it. One cookie per flow, so parallel logins in two tabs both work.
/// </summary>
public static class StateCookie
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    public static string CreateBinding()
    {
        return Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    }

    /// <summary>
    /// Over https the <c>__Host-</c> prefix makes browsers refuse the cookie unless it is Secure,
    /// host-only and Path=/, so a sibling subdomain cannot plant one.
    /// </summary>
    public static string Name(string stateKey, bool secure)
    {
        return (secure ? "__Host-" : string.Empty) + "oidc-state-" + stateKey;
    }

    /// <summary>
    /// Also used for deletion: ResponseCookies.Delete clears Max-Age and sets a past Expires.
    /// </summary>
    public static CookieOptions Options(bool secure)
    {
        return new CookieOptions
        {
            HttpOnly = true,
            Secure = secure,
            // Lax is sent on the top-level GET redirect back from the identity provider.
            SameSite = SameSiteMode.Lax,
            Path = "/",
            MaxAge = Lifetime,
            IsEssential = true
        };
    }

    public static bool IsSameHost(string redirectUri, string requestHost)
    {
        return Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri)
            && string.Equals(uri.IdnHost, requestHost.Trim('[', ']'), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The URL of another plugin endpoint next to the callback, keeping any base path:
    /// <c>https://h/base/sso/OIDC/Callback/x</c> with <c>Start/x</c> gives <c>https://h/base/sso/OIDC/Start/x</c>.
    /// </summary>
    public static string SiblingUri(string redirectUri, string relativePath)
    {
        const string Marker = "/sso/OIDC/Callback/";
        var index = redirectUri.LastIndexOf(Marker, StringComparison.OrdinalIgnoreCase);
        return redirectUri[..(index + "/sso/OIDC/".Length)] + relativePath;
    }

    public static bool IsSecure(string redirectUri)
    {
        return redirectUri.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
    }

    public static bool Matches(string expected, string? presented)
    {
        if (string.IsNullOrEmpty(presented))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(expected),
            Encoding.ASCII.GetBytes(presented));
    }

    private static string Base64UrlEncode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}

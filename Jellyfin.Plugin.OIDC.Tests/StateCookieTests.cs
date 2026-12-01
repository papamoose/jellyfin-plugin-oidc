using Jellyfin.Plugin.OIDC.Services;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Jellyfin.Plugin.OIDC.Tests;

/// <summary>
/// The state cookie is what stops a callback URL from being completed in a browser other than
/// the one that started the login. These cover the parts of it that decide that.
/// </summary>
public class StateCookieTests
{
    [Fact]
    public void MatchingBindingIsAccepted()
    {
        var binding = StateCookie.CreateBinding();
        Assert.True(StateCookie.Matches(binding, binding));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-the-binding")]
    public void MissingOrDifferentBindingIsRefused(string? presented)
    {
        Assert.False(StateCookie.Matches(StateCookie.CreateBinding(), presented));
    }

    [Fact]
    public void BindingsAreRandomAndCookieSafe()
    {
        var a = StateCookie.CreateBinding();
        var b = StateCookie.CreateBinding();
        Assert.NotEqual(a, b);
        Assert.Equal(43, a.Length); // 32 bytes, base64url without padding
        Assert.Matches("^[A-Za-z0-9_-]+$", a);
    }

    [Fact]
    public void HttpsUsesHostPrefixAndSecure()
    {
        Assert.True(StateCookie.IsSecure("https://jelly.example.com/sso/OIDC/Callback/x"));
        Assert.StartsWith("__Host-", StateCookie.Name("abc", secure: true));
        Assert.True(StateCookie.Options(secure: true).Secure);
    }

    [Fact]
    public void PlainHttpCannotUseHostPrefix()
    {
        // Browsers drop a __Host- cookie that is not Secure, and drop Secure cookies over http.
        Assert.False(StateCookie.IsSecure("http://192.168.1.10:8096/sso/OIDC/Callback/x"));
        Assert.Equal("oidc-state-abc", StateCookie.Name("abc", secure: false));
        Assert.False(StateCookie.Options(secure: false).Secure);
    }

    [Fact]
    public void CookieIsHttpOnlyLaxAndShortLived()
    {
        var options = StateCookie.Options(secure: true);
        Assert.True(options.HttpOnly);
        Assert.Equal(SameSiteMode.Lax, options.SameSite);
        Assert.Equal("/", options.Path);
        Assert.Null(options.Domain);
        Assert.Equal(StateCookie.Lifetime, options.MaxAge);
    }

    [Theory]
    [InlineData("https://jelly.example.com/sso/OIDC/Callback/a", "jelly.example.com", true)]
    [InlineData("https://jelly.example.com/sso/OIDC/Callback/a", "JELLY.example.com", true)]
    [InlineData("https://jelly.example.com/sso/OIDC/Callback/a", "192.168.1.5", false)]
    [InlineData("https://[fd00::5]/sso/OIDC/Callback/a", "[fd00::5]", true)]
    public void HostComparisonIgnoresCaseSchemeAndBrackets(string redirectUri, string requestHost, bool same)
    {
        Assert.Equal(same, StateCookie.IsSameHost(redirectUri, requestHost));
    }

    [Theory]
    [InlineData("https://jelly.example.com/sso/OIDC/Callback/authelia", "https://jelly.example.com/sso/OIDC/Start/authelia")]
    [InlineData("https://h.example/jellyfin/sso/OIDC/Callback/authelia", "https://h.example/jellyfin/sso/OIDC/Start/authelia")]
    public void StartUrlKeepsTheBasePath(string redirectUri, string expected)
    {
        Assert.Equal(expected, StateCookie.SiblingUri(redirectUri, "Start/authelia"));
    }
}

using Jellyfin.Plugin.OIDC.Configuration;
using Xunit;

namespace Jellyfin.Plugin.OIDC.Tests;

/// <summary>
/// The client secret can come from the plugin configuration or from JELLYFIN_OIDC_SECRET.
/// Process-wide environment, so the tests that set it run in one class, one at a time.
/// </summary>
public class ClientSecretTests
{
    private const string Variable = OidcProviderConfig.ClientSecretEnvironmentVariable;

    [Fact]
    public void EmptyFieldUsesTheEnvironmentVariable()
    {
        WithVariable("from-env", () =>
            Assert.Equal("from-env", new OidcProviderConfig().ResolveClientSecret()));
    }

    [Fact]
    public void FieldTakesPrecedenceOverTheEnvironmentVariable()
    {
        WithVariable("from-env", () =>
            Assert.Equal("from-field", new OidcProviderConfig { ClientSecret = "from-field" }.ResolveClientSecret()));
    }

    [Fact]
    public void NeitherSetGivesEmptySecret()
    {
        WithVariable(null, () =>
            Assert.Equal(string.Empty, new OidcProviderConfig().ResolveClientSecret()));
    }

    private static void WithVariable(string? value, Action test)
    {
        var previous = Environment.GetEnvironmentVariable(Variable);
        Environment.SetEnvironmentVariable(Variable, value);
        try
        {
            test();
        }
        finally
        {
            Environment.SetEnvironmentVariable(Variable, previous);
        }
    }
}

using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Database.Implementations.Entities;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Providers;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.OIDC.Services;

public class ProfileImageService
{
    /// <summary>Largest profile image accepted. Larger downloads are abandoned.</summary>
    public const long MaxImageBytes = 5 * 1024 * 1024;

    /// <summary>
    /// Budget for the whole download, body included. HttpClient.Timeout stops counting once the
    /// headers arrive, so a server sending one byte at a time would otherwise hold the login open.
    /// </summary>
    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromSeconds(15);

    private static readonly HttpRequestOptionsKey<string[]> TrustedEndpointsKey = new("OidcTrustedEndpoints");

    // The picture URL comes from a claim, not from the admin. The connect callback resolves the
    // host itself and refuses non-public addresses at connect time, so neither a redirect nor a
    // DNS answer that changes between check and use can reach the LAN. The identity provider's
    // own host and port is the one exception: an admin configured it, and IdPs on a LAN serve
    // avatars.
    private static readonly HttpClient ImageClient = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = true,
        MaxAutomaticRedirections = 3,
        UseProxy = false,
        UseCookies = false,
        ConnectTimeout = TimeSpan.FromSeconds(5),
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        ConnectCallback = ConnectToPermittedAddressAsync
    })
    {
        Timeout = DownloadTimeout
    };

    private readonly IUserManager _userManager;
    private readonly IServerConfigurationManager _serverConfigurationManager;
    private readonly IProviderManager _providerManager;
    private readonly ILogger<ProfileImageService> _logger;

    public ProfileImageService(
        IUserManager userManager,
        IServerConfigurationManager serverConfigurationManager,
        IProviderManager providerManager,
        ILogger<ProfileImageService> logger)
    {
        _userManager = userManager;
        _serverConfigurationManager = serverConfigurationManager;
        _providerManager = providerManager;
        _logger = logger;
    }

    /// <summary>
    /// Downloads the image at <paramref name="pictureUrl"/> and sets it as the user's profile
    /// image, overwriting any existing one. Never throws: avatar sync must not break login.
    /// </summary>
    public async Task ApplyProfileImageAsync(Guid userId, string? pictureUrl)
    {
        if (string.IsNullOrWhiteSpace(pictureUrl))
        {
            return;
        }

        if (!Uri.TryCreate(pictureUrl, UriKind.Absolute, out var pictureUri)
            || (pictureUri.Scheme != Uri.UriSchemeHttps && pictureUri.Scheme != Uri.UriSchemeHttp))
        {
            _logger.LogWarning("Ignoring profile image URL {Url}: not an absolute http(s) URL", pictureUrl);
            return;
        }

        try
        {
            using var timeout = new CancellationTokenSource(DownloadTimeout);
            using var response = await SendImageRequestAsync(pictureUri, GetIdentityProviderEndpoints(), timeout.Token)
                .ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "Failed to download profile image from {Url}: HTTP {Status}",
                    pictureUrl, (int)response.StatusCode);
                return;
            }

            var mimeType = response.Content.Headers.ContentType?.MediaType;
            if (string.IsNullOrEmpty(mimeType) || !mimeType.StartsWith("image/", StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning(
                    "Profile image URL {Url} returned non-image content type '{ContentType}'",
                    pictureUrl, mimeType ?? "(none)");
                return;
            }

            await using var image = await ReadLimitedAsync(response.Content, timeout.Token).ConfigureAwait(false);
            if (image == null)
            {
                _logger.LogWarning(
                    "Profile image from {Url} is larger than {MaxBytes} bytes; ignoring it",
                    pictureUrl, MaxImageBytes);
                return;
            }

            var extension = GetExtensionForMimeType(mimeType);

            var user = _userManager.GetUserById(userId);
            if (user == null)
            {
                _logger.LogWarning("User {UserId} not found while applying profile image", userId);
                return;
            }

            var userDataPath = Path.Combine(
                _serverConfigurationManager.ApplicationPaths.UserConfigurationDirectoryPath,
                user.Username);
            var imagePath = Path.Combine(userDataPath, "profile" + extension);

            if (user.ProfileImage is not null)
            {
                await _userManager.ClearProfileImageAsync(user).ConfigureAwait(false);
            }

            user.ProfileImage = new ImageInfo(imagePath);

            await _providerManager.SaveImage(image, mimeType, user.ProfileImage.Path).ConfigureAwait(false);

            await _userManager.UpdateUserAsync(user).ConfigureAwait(false);

            _logger.LogInformation("Applied OIDC profile image for user {Username}", user.Username);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to apply profile image from {Url}", pictureUrl);
        }
    }

    /// <summary>
    /// GETs <paramref name="uri"/>, connecting only to public addresses or to one of
    /// <paramref name="trustedEndpoints"/> ("host:port"). Every redirect hop is checked the same way.
    /// </summary>
    internal static async Task<HttpResponseMessage> SendImageRequestAsync(
        Uri uri,
        string[] trustedEndpoints,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Options.Set(TrustedEndpointsKey, trustedEndpoints);
        return await ImageClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the body into memory, or returns null as soon as it exceeds <see cref="MaxImageBytes"/>.
    /// </summary>
    internal static async Task<MemoryStream?> ReadLimitedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength > MaxImageBytes)
        {
            return null;
        }

        var buffer = new MemoryStream();
        var source = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (source.ConfigureAwait(false))
        {
            var chunk = new byte[81920];
            int read;
            while ((read = await source.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxImageBytes)
                {
                    await buffer.DisposeAsync().ConfigureAwait(false);
                    return null;
                }

                buffer.Write(chunk, 0, read);
            }
        }

        buffer.Position = 0;
        return buffer;
    }

    /// <summary>
    /// "host:port" of every configured Authority, in the form the connect callback sees
    /// (IdnHost: punycode, IPv6 without brackets).
    /// </summary>
    internal static string[] GetIdentityProviderEndpoints()
    {
        var providers = OidcPlugin.Instance?.Configuration.Providers ?? new();
        return providers
            .Select(p => Uri.TryCreate(p.Authority, UriKind.Absolute, out var uri) ? EndpointKey(uri.IdnHost, uri.Port) : null)
            .Where(endpoint => endpoint != null)
            .Select(endpoint => endpoint!)
            .ToArray();
    }

    internal static string EndpointKey(string host, int port)
    {
        return host.ToLowerInvariant() + ":" + port.ToString(CultureInfo.InvariantCulture);
    }

    private static async ValueTask<Stream> ConnectToPermittedAddressAsync(
        SocketsHttpConnectionContext context,
        CancellationToken cancellationToken)
    {
        var host = context.DnsEndPoint.Host;
        var trusted = context.InitialRequestMessage.Options.TryGetValue(TrustedEndpointsKey, out var trustedEndpoints)
            && trustedEndpoints.Contains(EndpointKey(host, context.DnsEndPoint.Port));

        var addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        var permitted = trusted ? addresses : addresses.Where(OutboundAddressPolicy.IsPublic).ToArray();
        if (permitted.Length == 0)
        {
            throw new HttpRequestException(
                $"Refusing to fetch a profile image from '{host}': it does not resolve to a public address");
        }

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(permitted, context.DnsEndPoint.Port, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static string GetExtensionForMimeType(string mimeType)
    {
        return mimeType.ToLowerInvariant() switch
        {
            "image/png" => ".png",
            "image/gif" => ".gif",
            "image/webp" => ".webp",
            "image/jpg" or "image/jpeg" => ".jpg",
            _ => ".jpg"
        };
    }
}

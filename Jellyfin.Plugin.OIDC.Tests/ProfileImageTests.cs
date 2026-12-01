using System.Net;
using System.Net.Sockets;
using System.Text;
using Jellyfin.Plugin.OIDC.Services;
using Xunit;

namespace Jellyfin.Plugin.OIDC.Tests;

/// <summary>
/// The picture claim is attacker-influenced. These cover the two limits on what fetching it
/// can do: which addresses the server will connect to, and how much it will read.
/// </summary>
public class ProfileImageTests
{
    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("10.1.2.3")]
    [InlineData("100.64.0.1")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.1.1")]
    [InlineData("198.18.0.1")]
    [InlineData("224.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:10.0.0.1")]
    [InlineData("fc00::1")]
    [InlineData("fd12:3456::1")]
    [InlineData("fe80::1")]
    [InlineData("ff02::1")]
    [InlineData("64:ff9b::a00:1")]
    [InlineData("2001:db8::1")]
    [InlineData("2001::1")]
    [InlineData("2002:a00:1::1")]
    public void NonPublicAddressesAreRefused(string address)
    {
        Assert.False(OutboundAddressPolicy.IsPublic(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("1.1.1.1")]
    [InlineData("8.8.8.8")]
    [InlineData("172.15.255.255")]
    [InlineData("172.32.0.1")]
    [InlineData("100.128.0.1")]
    [InlineData("::ffff:8.8.8.8")]
    [InlineData("2606:4700:4700::1111")]
    public void PublicAddressesAreAllowed(string address)
    {
        Assert.True(OutboundAddressPolicy.IsPublic(IPAddress.Parse(address)));
    }

    [Fact]
    public async Task LoopbackIsRefusedAtConnectTime()
    {
        using var server = LoopbackServer.Start("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 0\r\n\r\n");
        await Assert.ThrowsAsync<HttpRequestException>(
            () => ProfileImageService.SendImageRequestAsync(server.Uri("127.0.0.1"), [], CancellationToken.None));
        Assert.Equal(0, server.Connections);
    }

    [Fact]
    public async Task IdentityProviderEndpointMayBePrivate()
    {
        using var server = LoopbackServer.Start("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 0\r\n\r\n");
        using var response = await ProfileImageService.SendImageRequestAsync(
            server.Uri("127.0.0.1"), [server.Endpoint("127.0.0.1")], CancellationToken.None);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task OtherPortOnIdentityProviderHostIsRefused()
    {
        // Trust covers the IdP's own service, not every service on its machine.
        using var idp = LoopbackServer.Start("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        using var other = LoopbackServer.Start("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 0\r\n\r\n");
        await Assert.ThrowsAsync<HttpRequestException>(
            () => ProfileImageService.SendImageRequestAsync(
                other.Uri("127.0.0.1"), [idp.Endpoint("127.0.0.1")], CancellationToken.None));
        Assert.Equal(0, other.Connections);
    }

    [Fact]
    public async Task StalledBodyIsAbandoned()
    {
        // Headers arrive, then the body never finishes. The read must give up, not hold the login.
        using var server = LoopbackServer.Start(
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 1000\r\n\r\nx", holdOpen: true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        using var response = await ProfileImageService.SendImageRequestAsync(
            server.Uri("127.0.0.1"), [server.Endpoint("127.0.0.1")], timeout.Token);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => ProfileImageService.ReadLimitedAsync(response.Content, timeout.Token));
    }

    [Fact]
    public void IdentityProviderEndpointUsesTheConnectForm()
    {
        // The connect callback sees IdnHost: no IPv6 brackets, punycode names, lower case.
        var ipv6 = new Uri("https://[FD00::5]/");
        Assert.Equal("fd00::5:443", ProfileImageService.EndpointKey(ipv6.IdnHost, ipv6.Port));
        var idn = new Uri("https://bücher.example:8443/");
        Assert.Equal("xn--bcher-kva.example:8443", ProfileImageService.EndpointKey(idn.IdnHost, idn.Port));
    }

    [Fact]
    public async Task RedirectFromTrustedHostToPrivateHostIsRefused()
    {
        // The trusted host may be private, but a redirect it sends is checked like any other URL.
        using var target = LoopbackServer.Start("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        using var redirector = LoopbackServer.Start(
            $"HTTP/1.1 302 Found\r\nLocation: {target.Uri("localhost")}\r\nContent-Length: 0\r\n\r\n");
        await Assert.ThrowsAsync<HttpRequestException>(
            () => ProfileImageService.SendImageRequestAsync(
                redirector.Uri("127.0.0.1"), [redirector.Endpoint("127.0.0.1")], CancellationToken.None));
        Assert.Equal(1, redirector.Connections);
        Assert.Equal(0, target.Connections);
    }

    [Fact]
    public async Task ImageAtTheLimitIsRead()
    {
        using var content = new ByteArrayContent(new byte[ProfileImageService.MaxImageBytes]);
        await using var image = await ProfileImageService.ReadLimitedAsync(content, CancellationToken.None);
        Assert.NotNull(image);
        Assert.Equal(ProfileImageService.MaxImageBytes, image!.Length);
        Assert.Equal(0, image.Position);
    }

    [Fact]
    public async Task ImageOverTheLimitIsRefused()
    {
        using var content = new ByteArrayContent(new byte[ProfileImageService.MaxImageBytes + 1]);
        Assert.Null(await ProfileImageService.ReadLimitedAsync(content, CancellationToken.None));
    }

    [Fact]
    public async Task ImageOverTheLimitWithoutContentLengthIsRefused()
    {
        // A chunked response has no Content-Length, so the limit must hold while reading.
        using var content = new StreamContent(new MemoryStream(new byte[ProfileImageService.MaxImageBytes + 1]));
        content.Headers.ContentLength = null;
        Assert.Null(content.Headers.ContentLength);
        Assert.Null(await ProfileImageService.ReadLimitedAsync(content, CancellationToken.None));
    }

    /// <summary>Answers every connection on a loopback port with one canned response.</summary>
    private sealed class LoopbackServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stopped = new();
        private readonly byte[] _response;
        private readonly bool _holdOpen;
        private int _connections;

        private LoopbackServer(string response, bool holdOpen)
        {
            _response = Encoding.ASCII.GetBytes(response);
            _holdOpen = holdOpen;
        }

        public int Connections => Volatile.Read(ref _connections);

        public static LoopbackServer Start(string response, bool holdOpen = false)
        {
            var server = new LoopbackServer(response, holdOpen);
            server._listener.Start();
            _ = server.AcceptLoopAsync();
            return server;
        }

        public Uri Uri(string host) => new($"http://{host}:{Port}/avatar.png");

        public string Endpoint(string host) => ProfileImageService.EndpointKey(host, Port);

        private int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public void Dispose()
        {
            _stopped.Cancel();
            _listener.Stop();
        }

        private async Task AcceptLoopAsync()
        {
            try
            {
                while (true)
                {
                    using var client = await _listener.AcceptTcpClientAsync();
                    Interlocked.Increment(ref _connections);
                    var stream = client.GetStream();
                    var buffer = new byte[4096];
                    _ = await stream.ReadAsync(buffer);
                    await stream.WriteAsync(_response);
                    if (_holdOpen)
                    {
                        await Task.Delay(Timeout.Infinite, _stopped.Token);
                    }
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException or OperationCanceledException)
            {
                // Listener stopped.
            }
        }
    }
}

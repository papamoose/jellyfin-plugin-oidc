using System.Net;
using System.Net.Sockets;

namespace Jellyfin.Plugin.OIDC.Services;

/// <summary>
/// Decides whether the server may connect to an address on behalf of a URL it did not choose
/// (the <c>picture</c> claim). Only globally routable unicast addresses pass, so a claim cannot
/// point the server at loopback, the LAN, the container network or cloud metadata endpoints.
/// </summary>
public static class OutboundAddressPolicy
{
    public static bool IsPublic(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        var b = address.GetAddressBytes();

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return !(b[0] == 0                                    // 0.0.0.0/8 "this network"
                || b[0] == 10                                     // 10.0.0.0/8 private
                || (b[0] == 100 && (b[1] & 0xC0) == 64)           // 100.64.0.0/10 CGNAT
                || b[0] == 127                                    // 127.0.0.0/8 loopback
                || (b[0] == 169 && b[1] == 254)                   // 169.254.0.0/16 link-local, metadata
                || (b[0] == 172 && (b[1] & 0xF0) == 16)           // 172.16.0.0/12 private
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)        // 192.0.0.0/24 IETF
                || (b[0] == 192 && b[1] == 0 && b[2] == 2)        // 192.0.2.0/24 documentation
                || (b[0] == 192 && b[1] == 168)                   // 192.168.0.0/16 private
                || (b[0] == 198 && (b[1] & 0xFE) == 18)           // 198.18.0.0/15 benchmarking
                || (b[0] == 198 && b[1] == 51 && b[2] == 100)     // 198.51.100.0/24 documentation
                || (b[0] == 203 && b[1] == 0 && b[2] == 113)      // 203.0.113.0/24 documentation
                || b[0] >= 224);                                  // multicast, reserved, broadcast
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            // Only global unicast (2000::/3) is public. That excludes ::, ::1, fc00::/7,
            // fe80::/10, ff00::/8 and 64:ff9b::/96. Inside it, exclude the ranges that embed
            // an IPv4 address (6to4, Teredo) and the documentation range.
            if ((b[0] & 0xE0) != 0x20)
            {
                return false;
            }

            var isTeredo = b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00;
            var isDocumentation = b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8;
            var is6To4 = b[0] == 0x20 && b[1] == 0x02;
            return !(isTeredo || isDocumentation || is6To4);
        }

        return false;
    }
}

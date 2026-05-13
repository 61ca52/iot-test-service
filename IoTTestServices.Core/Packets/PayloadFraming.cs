using System.Buffers.Binary;

namespace IoTTestServices.Core.Packets;

/// <summary>
/// Optional client payload framing parsed on every UDP / TCP / TLS / DTLS packet.
/// Enables one-way delay (modulo clock sync) and per-flow loss / reorder analysis
/// without changing echo semantics.
///
/// Layout (big-endian, 17 bytes total):
///   0..3  : ASCII magic "IoT?"           (0x49 0x6F 0x54 0x3F)
///   4     : version byte                  (0x01)
///   5..8  : sequence (uint32, per flow)
///   9..16 : send time, ns since unix epoch (int64)
///   17... : application payload (echoed unchanged)
///
/// Devices not using the framing produce NULLs in the parsed columns; the wire
/// protocol stays backward compatible.
/// </summary>
public static class PayloadFraming
{
    public const int PrefixSize = 17;
    public const byte CurrentVersion = 0x01;

    private const byte M0 = (byte)'I';
    private const byte M1 = (byte)'o';
    private const byte M2 = (byte)'T';
    private const byte M3 = (byte)'?';

    /// <summary>
    /// Earliest accepted send time: 2020-01-01T00:00:00Z in unix-ns. Rejects all-zero
    /// or near-zero parses as garbage rather than as packets in flight for 50 years.
    /// </summary>
    public const long MinPlausibleSentUnixNs = 1577836800L * 1_000_000_000L;

    // Max future slack: ~24 h past now. A claimed send time that far ahead is
    // far more likely a byte-sequence collision than a real probe.
    private const long MaxFutureSlackNs = 24L * 60L * 60L * 1_000_000_000L;

    /// <summary>
    /// True when <paramref name="payload"/> starts with a recognised framing prefix
    /// and the parsed send time is in a plausible wall-clock window. Payload bytes
    /// are not consumed; callers still record / echo the full payload verbatim.
    /// Returns false (with zeroed outputs) for short payloads, magic / version
    /// mismatch, or a send time outside <see cref="MinPlausibleSentUnixNs"/>..now+24h.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<byte> payload, out long sequence, out long sentUnixNs)
    {
        sequence = 0;
        sentUnixNs = 0;

        if (payload.Length < PrefixSize) return false;
        if (payload[0] != M0 || payload[1] != M1 || payload[2] != M2 || payload[3] != M3) return false;
        if (payload[4] != CurrentVersion) return false;

        var seq = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(5, 4));
        var sent = BinaryPrimitives.ReadInt64BigEndian(payload.Slice(9, 8));

        if (sent < MinPlausibleSentUnixNs) return false;

        var maxAcceptedNs = (DateTime.UtcNow - DateTime.UnixEpoch).Ticks * 100L + MaxFutureSlackNs;
        if (sent > maxAcceptedNs) return false;

        sequence = seq;
        sentUnixNs = sent;
        return true;
    }
}

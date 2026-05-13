namespace IoTTestServices.Core.Tls;

/// <summary>Parses a TLS ClientHello (1.0-1.3) from a peeked raw TCP buffer.</summary>
public static class TlsClientHelloParser
{
    public readonly record struct ClientHelloInfo(
        byte VersionMajor,
        byte VersionMinor,
        int[] CipherSuites);

    public static bool TryParse(ReadOnlySpan<byte> data, out ClientHelloInfo info)
    {
        info = default;

        // record header: content_type(1) + version(2) + length(2) = 5 bytes
        if (data.Length < 5)
            return false;

        // content_type must be Handshake (22); record version not enforced
        if (data[0] != 22)
            return false;

        var handshakeOffset = 5;

        // handshake type(1) + length(3) = 4 bytes
        if (data.Length < handshakeOffset + 4)
            return false;

        // handshake type must be ClientHello (1)
        if (data[handshakeOffset] != 1)
            return false;

        var bodyOffset = handshakeOffset + 4;

        // body: version(2) + random(32) = 34 bytes minimum
        if (data.Length < bodyOffset + 34)
            return false;

        var versionMajor = data[bodyOffset];
        var versionMinor = data[bodyOffset + 1];
        var idx = bodyOffset + 34;

        // session_id: 1-byte length prefix
        if (data.Length <= idx)
            return false;
        var sessionIdLen = data[idx++];
        idx += sessionIdLen;

        // cipher_suites: 2-byte length prefix, then uint16 values
        if (data.Length < idx + 2)
            return false;
        var cipherSuitesLen = ReadUint16(data, idx);
        idx += 2;

        if (data.Length < idx + cipherSuitesLen || cipherSuitesLen < 2)
            return false;

        var suiteCount = cipherSuitesLen / 2;
        var cipherSuites = new int[suiteCount];
        for (var i = 0; i < suiteCount; i++)
        {
            cipherSuites[i] = ReadUint16(data, idx + i * 2);
        }

        info = new ClientHelloInfo(versionMajor, versionMinor, cipherSuites);
        return true;
    }

    private static int ReadUint16(ReadOnlySpan<byte> buf, int offset) =>
        (buf[offset] << 8) | buf[offset + 1];
}

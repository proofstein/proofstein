using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;

namespace ClaimsDesk.Crypto;

/// <summary>
/// Bundles for assessors. Their tablets open a bundle offline with the Java
/// edition of the same library.
/// </summary>
public static class AssessorBundle
{
    /// <summary>Pack a document for an assessor's tablet.</summary>
    public static byte[] Pack(byte[] key, byte[] document)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var aead = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305(); //@PS cs-l1-chacha|ChaCha20-Poly1305|1|algorithm|Bouncy Castle AEAD for assessor bundles
        aead.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));

        var body = new byte[aead.GetOutputSize(document.Length)];
        var written = aead.ProcessBytes(document, 0, document.Length, body, 0);
        aead.DoFinal(body, written);
        return [.. nonce, .. body];
    }
}

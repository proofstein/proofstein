using System.Security.Cryptography;

namespace ClaimsDesk.Crypto;

/// <summary>
/// Sealing for the documents attached to a claim: photographs, invoices and
/// medical reports.
/// </summary>
public static class DocumentCipher
{
    private const int NonceBytes = 12;
    private const int TagBytes = 16;

    /// <summary>Seal a document. The nonce and the tag precede the ciphertext.</summary>
    public static byte[] Seal(byte[] key, byte[] document, byte[] label)
    {
        var sealedDocument = new byte[NonceBytes + TagBytes + document.Length];
        var nonce = sealedDocument.AsSpan(0, NonceBytes);
        RandomNumberGenerator.Fill(nonce);

        using var aead = new AesGcm(key, TagBytes); //@PS cs-l1-aesgcm|AES-256-GCM|1|algorithm|claim document AEAD
        aead.Encrypt(nonce, document, sealedDocument.AsSpan(NonceBytes + TagBytes), sealedDocument.AsSpan(NonceBytes, TagBytes), label);
        return sealedDocument;
    }
}

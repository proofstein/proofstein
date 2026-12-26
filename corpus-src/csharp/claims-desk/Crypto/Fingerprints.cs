using ContentHash = System.Security.Cryptography.SHA256; //@PS +cs-l2-sha256

namespace ClaimsDesk.Crypto;

/// <summary>
/// Document fingerprints. The hash is imported under a local name because the
/// document index does not care which one it is.
/// </summary>
public static class Fingerprints
{
    /// <summary>The name a document is filed under.</summary>
    public static string Of(byte[] document) =>
        Convert.ToHexStringLower(ContentHash.HashData(document)); //@PS cs-l2-sha256|SHA-256|2|algorithm|aliased import: System.Security.Cryptography.SHA256 imported as ContentHash
}

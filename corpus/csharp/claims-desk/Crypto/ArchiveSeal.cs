using System.Security.Cryptography;

namespace ClaimsDesk.Crypto;

/// <summary>
/// Seals over closed claims. The archive is written once and read by lawyers, so
/// the size of a hash-based signature does not matter and its assumptions do.
/// </summary>
public static class ArchiveSeal
{
    /// <summary>Seal the record of a closed claim.</summary>
    public static byte[] Seal(byte[] record)
    {
        using var key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        return key.SignData(record);
    }
}

using System.Security.Cryptography;

namespace ClaimsDesk.Crypto;

/// <summary>
/// Key agreement with the reinsurer. Large claims travel over this link with
/// their medical reports, so it is post-quantum.
/// </summary>
public static class ReinsurerLink
{
    /// <summary>Generate a key pair and return the half the reinsurer needs.</summary>
    public static byte[] Offer()
    {
        using var key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); //@PS cs-l1-mlkem|ML-KEM-768|1|algorithm|reinsurer key agreement
        return key.ExportEncapsulationKey();
    }
}

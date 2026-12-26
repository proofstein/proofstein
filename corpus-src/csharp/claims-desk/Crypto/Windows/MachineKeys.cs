using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace ClaimsDesk.Crypto.Windows;

/// <summary>
/// Keys the department's Windows servers hold in the CNG key store. The class
/// compiles everywhere; its callers check for Windows first.
/// </summary>
[SupportedOSPlatform("windows")]
public static class MachineKeys
{
    /// <summary>Sign the server's nightly inventory.</summary>
    public static byte[] SignInventory(byte[] inventory)
    {
        using var key = CngKey.Create(CngAlgorithm.ECDsaP384); //@PS cs-l1-cng-ecdsa|ECDSA-P384|1|algorithm|CNG machine key for the nightly inventory
        using var signer = new ECDsaCng(key);
        return signer.SignData(inventory, HashAlgorithmName.SHA384);
    }

    /// <summary>The public half offered to a branch office's server.</summary>
    public static byte[] BranchOffer()
    {
        using var agreement = new ECDiffieHellmanCng(ECCurve.NamedCurves.nistP256); //@PS cs-l1-cng-ecdh|ECDH-P256|1|algorithm|CNG key agreement with a branch office
        return agreement.ExportSubjectPublicKeyInfo();
    }
}

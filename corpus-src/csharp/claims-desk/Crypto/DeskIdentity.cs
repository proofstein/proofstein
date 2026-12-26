using System.Security.Cryptography;

namespace ClaimsDesk.Crypto;

/// <summary>
/// The desk's classical keys. The regulator's upload portal takes RSA and
/// nothing else; the P-256 key identifies the desk to the policy system.
/// </summary>
public sealed class DeskIdentity : IDisposable
{
    private readonly RSA _regulator;
    private readonly ECDsa _policySystem;

    private DeskIdentity(RSA regulator, ECDsa policySystem)
    {
        _regulator = regulator;
        _policySystem = policySystem;
    }

    /// <summary>Create a fresh identity. Production desks load theirs from disk.</summary>
    public static DeskIdentity Generate()
    {
        var regulator = RSA.Create(3072); //@PS cs-l1-rsa|RSA-3072|1|algorithm|regulator export key
        var policySystem = ECDsa.Create(ECCurve.NamedCurves.nistP256); //@PS cs-l1-ecdsa|ECDSA-P256|1|algorithm|policy system identity key
        return new DeskIdentity(regulator, policySystem);
    }

    /// <summary>Sign an export for the regulator.</summary>
    public byte[] SignExport(byte[] export) =>
        _regulator.SignData(export, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    /// <summary>Sign a request to the policy system.</summary>
    public byte[] SignRequest(byte[] request) => _policySystem.SignData(request, HashAlgorithmName.SHA256);

    public void Dispose()
    {
        _regulator.Dispose();
        _policySystem.Dispose();
    }
}

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using LetterSigner = Org.BouncyCastle.Crypto.Signers.Ed25519Signer; //@PS +cs-l2-ed25519

namespace ClaimsDesk.Crypto;

/// <summary>
/// Signatures over decisions. A decision can be contested for ten years, so the
/// filed copy is signed with ML-DSA. The letter that goes to the policy holder
/// carries a signature short enough for its barcode.
/// </summary>
public static class DecisionSigner
{
    /// <summary>Sign the filed copy of a decision.</summary>
    public static byte[] Sign(byte[] decision)
    {
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65); //@PS cs-l1-mldsa|ML-DSA-65|1|algorithm|decision signing key
        return key.SignData(decision);
    }

    /// <summary>Sign the letter that tells the policy holder.</summary>
    public static byte[] SignLetter(byte[] letter)
    {
        var signer = new LetterSigner(); //@PS cs-l2-ed25519|Ed25519|2|algorithm|aliased import: Bouncy Castle Ed25519Signer imported as LetterSigner
        signer.Init(true, new Ed25519PrivateKeyParameters(new SecureRandom()));
        signer.BlockUpdate(letter, 0, letter.Length);
        return signer.GenerateSignature();
    }
}

using System.Security.Cryptography;

namespace ClaimsDesk.Crypto;

/// <summary>Reviewer passwords, callback codes and document keys.</summary>
public static class Access
{
    private const int Iterations = 600_000;

    /// <summary>The stored record for a password: the salt, then the hash.</summary>
    public static byte[] HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32); //@PS cs-l1-pbkdf2|PBKDF2|1|algorithm|reviewer password hash
        return [.. salt, .. hash];
    }

    /// <summary>The code a caller reads back to prove who was rung.</summary>
    public static int CallbackCode()
    {
        var generator = new Random(Environment.TickCount); //@PS cs-l1-random|System.Random PRNG|1|algorithm|callback code drawn from System.Random seeded with the tick count, a predictable generator
        return generator.Next(1_000_000);
    }

    /// <summary>A fresh document key.</summary>
    public static byte[] NewKey() => RandomNumberGenerator.GetBytes(32);
}

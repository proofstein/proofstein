using System.Text;
using ClaimsDesk.Crypto;

namespace ClaimsDesk.Storage;

/// <summary>
/// Document stores. A store is resolved by the name in the config file, so
/// adding one does not mean touching the entry point.
/// </summary>
public sealed class DocumentStore
{
    private delegate byte[] Sealer(byte[] key, byte[] document, byte[] label);

    private static readonly Dictionary<string, Sealer> Sealers = new()
    {
        ["sealed-memory"] = DocumentCipher.Seal, //@PS +cs-l3-wrapper
        ["sealed-share"] = DocumentCipher.Seal,
    };

    private readonly Dictionary<string, byte[]> _items = [];
    private readonly Sealer _sealer;
    private readonly byte[] _key;

    private DocumentStore(Sealer sealer, byte[] key)
    {
        _sealer = sealer;
        _key = key;
    }

    /// <summary>Resolve a store by config name.</summary>
    public static DocumentStore Open(string name, byte[] key) =>
        Sealers.TryGetValue(name, out var sealer)
            ? new DocumentStore(sealer, key)
            : throw new ArgumentException($"unknown store {name}", nameof(name));

    /// <summary>Seal a document, file it, and return the bytes it takes up.</summary>
    public int Put(string reference, byte[] document)
    {
        var stored = _sealer(_key, document, Encoding.UTF8.GetBytes(reference)); //@PS cs-l3-wrapper|AES-256-GCM|3|algorithm|AEAD reached only through the store table; its helper is in Crypto/DocumentCipher.cs
        _items[reference] = stored;
        return stored.Length;
    }
}

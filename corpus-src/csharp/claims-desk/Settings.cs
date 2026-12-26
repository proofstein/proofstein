using System.Text.Json;

namespace ClaimsDesk;

/// <summary>The subset of config/claims-desk.json the service uses.</summary>
public sealed record Settings(string Store, string DocumentCipher, string DecisionSignature, string KeyFile)
{
    /// <summary>Read the settings from disk.</summary>
    public static Settings Load(string path)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var desk = document.RootElement.GetProperty("desk");
        var crypto = document.RootElement.GetProperty("crypto");

        return new Settings(
            desk.GetProperty("store").GetString()!,
            crypto.GetProperty("documentCipher").GetString()!,
            crypto.GetProperty("decisionSignature").GetString()!,
            crypto.GetProperty("keyFile").GetString()!);
    }
}

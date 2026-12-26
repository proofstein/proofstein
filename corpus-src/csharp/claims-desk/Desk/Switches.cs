namespace ClaimsDesk.Desk;

/// <summary>The switches the desk's settings page shows.</summary>
/// <remarks>
/// This file carries no ground-truth entry. It is a negative case, and what it
/// tests is stated in METHODOLOGY.md, section 4. The strings are names and
/// labels; turning one on changes no cryptography.
/// </remarks>
public static class Switches
{
    /// <summary>One switch and the label beside it.</summary>
    public sealed record Switch(string Name, string Label, bool Enabled);

    /// <summary>Every switch the page knows.</summary>
    public static readonly IReadOnlyList<Switch> All =
    [
        new("hmac-help-bubble", "Explain HMAC in the partner form", true),
        new("3des-farewell", "Show the 3DES retirement notice", false),
        new("wide-table", "Wide claims table", false),
    ];
}

namespace ClaimsDesk.Scrypt;

/// <summary>
/// Letter templates. The folder is called Scrypt after the vendor of the letter
/// editor.
/// </summary>
/// <remarks>
/// This file carries no ground-truth entry. It is a negative case, and what it
/// tests is stated in METHODOLOGY.md, section 4. Nothing here derives a key.
/// </remarks>
public static class Templates
{
    /// <summary>The first line of a decision letter.</summary>
    public const string Opening = "{0}: about your claim";
}

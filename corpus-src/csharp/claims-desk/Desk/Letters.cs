using ClaimsDesk.Scrypt;

namespace ClaimsDesk.Desk;

/// <summary>The letters the desk sends.</summary>
/// <remarks>
/// This file carries no ground-truth entry. It is a negative case, and what it
/// tests is stated in METHODOLOGY.md, section 4. The import above is this
/// project's own namespace of letter templates.
/// </remarks>
public static class Letters
{
    /// <summary>The first line of a decision letter from one desk.</summary>
    public static string Opening(string desk) => string.Format(Templates.Opening, desk);
}

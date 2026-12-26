namespace ClaimsDesk.Desk;

/// <summary>Fixed sizes and numbers of the claims database.</summary>
/// <remarks>
/// This file carries no ground-truth entry. It is a negative case, and what it
/// tests is stated in METHODOLOGY.md, section 4. Every value here is the
/// project's own number; none of them configures cryptography.
/// </remarks>
public static class Limits
{
    /// <summary>Width of the OldReference column, which release 1 filled.</summary>
    public const int Sha1ReferenceLength = 40;

    /// <summary>The form page that asks which archive format a court wants.</summary>
    public const int XmssFormPage = 7;

    /// <summary>Claims a reviewer in the Falcon House office may hold open.</summary>
    public static int FalconOpenClaims { get; set; } = 25;

    /// <summary>Whether an old reference still fits its column.</summary>
    public static bool Fits(string reference) => reference.Length <= Sha1ReferenceLength;
}

namespace ClaimsDesk.Desk;

/// <summary>What a build was compiled with.</summary>
/// <remarks>
/// This file carries no ground-truth entry. It is a negative case, and what it
/// tests is stated in METHODOLOGY.md, section 4. The symbol below names an
/// algorithm; either branch is a string.
/// </remarks>
public static class BuildOptions
{
#if CLAIMS_DESK_ARGON2
    /// <summary>The edition shown in the title bar.</summary>
    public const string Edition = "pilot";
#else
    /// <summary>The edition shown in the title bar.</summary>
    public const string Edition = "standard";
#endif
}

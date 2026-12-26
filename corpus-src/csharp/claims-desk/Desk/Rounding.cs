namespace ClaimsDesk.Desk;

/// <summary>Rounds amounts for display.</summary>
/// <remarks>
/// This file carries no ground-truth entry. It is a negative case, and what it
/// tests is stated in METHODOLOGY.md, section 4. Only a comment below names an
/// algorithm.
/// </remarks>
public static class Rounding
{
    /// <summary>Round an estimate to the ten the letter prints.</summary>
    public static decimal ToTen(decimal amount)
    {
        // Release 1 sent the exact amount to the printer encrypted with RC4. The
        // letter has shown a rounded amount since, and the printer gets that.
        return Math.Round(amount / 10m) * 10m;
    }
}

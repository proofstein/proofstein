namespace ClaimsDesk.Desk;

/// <summary>Client for the damage estimation service, the DES.</summary>
/// <remarks>
/// This file carries no ground-truth entry. It is a negative case, and what it
/// tests is stated in METHODOLOGY.md, section 4. DES is what the department
/// calls the service; nothing here encrypts anything.
/// </remarks>
public sealed class DesClient(Uri baseAddress)
{
    /// <summary>The address an estimate for one claim is requested from.</summary>
    public Uri EstimateFor(string claim) => new(baseAddress, $"/des/v1/estimates/{claim}");

    /// <summary>The DES answers in cents.</summary>
    public static decimal ToAmount(long cents) => cents / 100m;
}

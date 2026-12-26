namespace ClaimsDesk.Desk;

/// <summary>The help text of the command.</summary>
/// <remarks>
/// This file carries no ground-truth entry. It is a negative case, and what it
/// tests is stated in METHODOLOGY.md, section 4. It prints text.
/// </remarks>
public static class HelpText
{
    private const string Text = """
        usage: ClaimsDesk [--config path]

        Seals claim documents and signs decisions.

        Reviewer accounts moved from the old portal were hashed with bcrypt and
        cannot sign in here. Ask the service desk for a new password.
        """;

    /// <summary>Print the text.</summary>
    public static void Print() => Console.WriteLine(Text);
}

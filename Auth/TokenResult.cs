using Spectre.Console;

namespace TeslaAuthRedone.Auth;

public record TokenResult
{
    public required string AccessToken { get; init; }
    public required string RefreshToken { get; init; }
    public required HTime ExpiresIn { get; init; }

    public void Display()
    {
        var rule = new Rule();
        AnsiConsole.Write(rule);

        var panel = new Panel(
                new Rows(
                    CreateTokenBlock("Access Token", AccessToken),
                    new Text(""),
                    CreateTokenBlock("Refresh Token", RefreshToken)
                ))
            .Header("Tesla API Tokens", Justify.Center)
            .Border(BoxBorder.Rounded)
            .Expand();

        AnsiConsole.Write(panel);
        AnsiConsole.WriteLine();

        AnsiConsole.MarkupLineInterpolated(
            $"[green]Valid for {ExpiresIn}[/]");

        AnsiConsole.Write(rule);
    }

    private static Panel CreateTokenBlock(string label, string token)
    {
        var content = new Rows(
            new Text(label, new Style(foreground: Color.Blue, decoration: Decoration.Bold)),
            new Text(token, new Style(decoration: Decoration.Italic))
                .Overflow(Overflow.Fold));

        return new Panel(content)
            .Border(BoxBorder.Square)
            .Expand();
    }
}

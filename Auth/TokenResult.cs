using Spectre.Console;

namespace TeslaAuthRedone.Auth;

public record TokenResult
{
    public required string AccessToken { get; init; }
    public required string RefreshToken { get; init; }
    public required HTime ExpiresIn { get; init; }

    public void Display()
    {
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLineInterpolated($"[bold blue]Access Token[/] [grey](valid for {ExpiresIn})[/]");
        AnsiConsole.WriteLine(AccessToken);

        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine("[bold blue]Refresh Token[/]");
        AnsiConsole.WriteLine(RefreshToken);

        AnsiConsole.WriteLine();
    }
}

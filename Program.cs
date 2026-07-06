using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Spectre.Console;
using TeslaAuthRedone.Auth;

var debug = false;
var configPath = "appsettings.json";

for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "-d":
        case "--debug":
            debug = true;
            break;
        case "-c":
        case "--config":
            if (++i < args.Length)
                configPath = args[i];
            break;
        case "--help":
            AnsiConsole.MarkupLine("[bold]Tesla Auth Redone[/]");
            AnsiConsole.MarkupLine("Securely generate Tesla Fleet API tokens.");
            AnsiConsole.WriteLine();
            AnsiConsole.MarkupLine("Usage: TeslaAuthRedone [[options]]");
            AnsiConsole.WriteLine();
            AnsiConsole.MarkupLine("[bold]Options:[/]");
            AnsiConsole.MarkupLine("  -d, --debug          Print debug output");
            AnsiConsole.MarkupLine("  -c, --config <path>  Config file path (default: appsettings.json)");
            AnsiConsole.MarkupLine("  --help               Show this help");
            AnsiConsole.MarkupLine("  --version            Show version");
            return 0;
        case "--version":
            AnsiConsole.MarkupLine("TeslaAuthRedone 1.0.0");
            return 0;
    }
}

CallbackServer? shutdownServer = null;

Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    shutdownServer?.Dispose();
    AnsiConsole.MarkupLine("\n[yellow]Interrupted. Exiting.[/]");
};

try
{
    var config = LoadConfig(configPath);

    if (debug)
    {
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: client_id={config.ClientId}[/]");
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: audience={config.Audience}[/]");
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: scopes={config.Scopes}[/]");
    }

    AnsiConsole.Write(new FigletText("Tesla\nAuth").Centered().Color(Color.Blue));
    AnsiConsole.Write(new Rule().Centered());
    AnsiConsole.MarkupLine("[grey]Securely generate Tesla Fleet API tokens[/]");
    AnsiConsole.WriteLine();

    var port = FindAvailablePort();
    var redirectUri = config.RedirectUri.Replace("{port}", port.ToString());

    if (debug)
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: using port {port}, redirect URI {redirectUri}[/]");

    var verifier = Pkce.GenerateCodeVerifier();
    var challenge = Pkce.ComputeCodeChallenge(verifier);
    var state = Pkce.GenerateState();

    var oauthClient = new OAuthClient();
    var authorizeUrl = oauthClient.BuildAuthorizeUrl(
        config.ClientId, redirectUri, challenge, state, config.Scopes, config.Audience);

    if (debug)
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: authorize URL: {authorizeUrl}[/]");

    using var callbackServer = new CallbackServer(port);
    shutdownServer = callbackServer;
    var serverTask = callbackServer.StartAsync();

    AnsiConsole.MarkupLine("[yellow]Opening browser for Tesla authorization...[/]");
    OpenBrowser(authorizeUrl);

    var callback = await AnsiConsole.Status()
        .Spinner(Spinner.Known.Dots)
        .SpinnerStyle(Style.Parse("yellow"))
        .StartAsync("Waiting for authorization...", async _ => await serverTask);

    shutdownServer = null;

    if (callback.IsError)
    {
        AnsiConsole.MarkupLineInterpolated($"[red]Authorization failed: {callback.ErrorMessage}[/]");
        return 1;
    }

    if (callback.State != state)
    {
        AnsiConsole.MarkupLine("[red]CSRF state mismatch! Possible CSRF attack.[/]");
        return 1;
    }

    AnsiConsole.MarkupLine("[green]Authorization successful! Exchanging code for tokens...[/]");

    var tokens = await oauthClient.ExchangeCodeAsync(
        config.ClientId, config.ClientSecret, callback.Code,
        verifier, redirectUri, config.Audience, callback.Issuer);

    AnsiConsole.WriteLine();
    tokens.Display();
    AnsiConsole.WriteLine();
    AnsiConsole.MarkupLine("[grey]Copy these tokens into your TeslaMate sign-in form.[/]");

    return 0;
}
catch (Exception ex)
{
    if (debug)
    {
        AnsiConsole.WriteException(ex, ExceptionFormats.ShortenEverything);
    }
    else
    {
        AnsiConsole.MarkupLineInterpolated($"[red]Error: {ex.Message}[/]");
    }
    return 1;
}

static AppConfig LoadConfig(string path)
{
    AppConfig config;

    if (File.Exists(path))
    {
        try
        {
            var json = File.ReadAllText(path);
            var fileConfig = JsonSerializer.Deserialize<AppConfigFile>(json);
            config = fileConfig?.Tesla ?? new AppConfig();
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException(
                $"Failed to parse config file '{path}': {ex.Message}", ex);
        }
    }
    else
    {
        config = new AppConfig();
    }

    config.ClientId = EnvOrConfig("TESLA_CLIENT_ID", config.ClientId);
    config.ClientSecret = EnvOrConfig("TESLA_CLIENT_SECRET", config.ClientSecret);
    config.Audience = EnvOrConfig("TESLA_AUDIENCE", config.Audience);
    config.Scopes = EnvOrConfig("TESLA_SCOPES", config.Scopes);

    if (string.IsNullOrEmpty(config.ClientId))
        throw new InvalidOperationException(
            "ClientId is required. Set in appsettings.json or env TESLA_CLIENT_ID.");
    if (string.IsNullOrEmpty(config.ClientSecret))
        throw new InvalidOperationException(
            "ClientSecret is required. Set in appsettings.json or env TESLA_CLIENT_SECRET.");
    if (string.IsNullOrEmpty(config.Audience))
        throw new InvalidOperationException(
            "Audience is required. Set in appsettings.json or env TESLA_AUDIENCE.");

    return config;
}

static string EnvOrConfig(string key, string current)
{
    var env = Environment.GetEnvironmentVariable(key);
    return !string.IsNullOrEmpty(env) ? env : current;
}

static int FindAvailablePort()
{
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var port = ((IPEndPoint)listener.LocalEndpoint).Port;
    listener.Stop();
    return port;
}

static void OpenBrowser(string url)
{
    try
    {
        Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
    }
    catch
    {
        AnsiConsole.MarkupLine("[yellow]Could not open browser automatically.[/]");
        AnsiConsole.MarkupLineInterpolated($"[yellow]Open this URL manually:[/]");
        AnsiConsole.WriteLine(url);
    }
}

internal record AppConfig
{
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
    public string Audience { get; set; } = "";
    public string RedirectUri { get; set; } = "http://127.0.0.1:{port}/callback";
    public string Scopes { get; set; } =
        "openid offline_access vehicle_device_data vehicle_location vehicle_cmds vehicle_charging_cmds";
}

internal record AppConfigFile
{
    public AppConfig? Tesla { get; init; }
}

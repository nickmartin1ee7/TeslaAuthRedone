using System.Diagnostics;
using System.Text.Json;
using System.Web;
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
    Environment.Exit(0);
};

try
{
    var mode = SelectMode();
    var config = LoadConfig(configPath, mode);

    if (debug)
    {
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: client_id={config.ClientId}[/]");
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: audience={config.Audience}[/]");
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: scopes={config.Scopes}[/]");
        AnsiConsole.MarkupLineInterpolated($"[dim]Debug: mode={mode}[/]");
    }

    AnsiConsole.Write(new FigletText("TeslaAuthRedone").Centered().Color(Color.Blue));
    AnsiConsole.Write(new Rule().Centered());
    var header = mode == ApiMode.OwnerApi
        ? "[grey]Securely generate Tesla Owner API tokens[/]"
        : "[grey]Securely generate Tesla Fleet API tokens[/]";
    AnsiConsole.MarkupLine(header);
    AnsiConsole.WriteLine();

    var port = 40000;

    var clientId = config.ClientId;
    var clientSecret = config.ClientSecret;
    var scopes = config.Scopes;
    var audience = config.Audience;

    if (mode == ApiMode.OwnerApi)
    {
        clientId = "ownerapi";
        clientSecret = null;
        scopes = "openid email offline_access";
        audience = null;
    }

    var redirectUri = mode == ApiMode.OwnerApi
        ? "tesla://auth/callback"
        : config.RedirectUri.Replace("{port}", port.ToString());

    var oauthClient = new OAuthClient();
    MyteslamateSession? myteslamateSession = null;

    string verifier, challenge, state;

    if (mode == ApiMode.OwnerApi)
    {
        AnsiConsole.WriteLine();
        myteslamateSession = await AnsiConsole.Status()
            .Spinner(Spinner.Known.Dots)
            .SpinnerStyle(Style.Parse("yellow"))
            .StartAsync("Preparing myteslamate session...", async _ =>
                await oauthClient.PrepareMyteslamateSessionAsync());

        verifier = myteslamateSession.CodeVerifier;
        challenge = myteslamateSession.CodeChallenge;
        state = myteslamateSession.State;
    }
    else
    {
        verifier = Pkce.GenerateCodeVerifier();
        challenge = Pkce.ComputeCodeChallenge(verifier);
        state = Pkce.GenerateState();
    }

    var authorizeUrl = oauthClient.BuildAuthorizeUrl(
        clientId, redirectUri, challenge, state, scopes, audience);

    if (mode == ApiMode.OwnerApi)
        authorizeUrl += "&locale=en-US&prompt=login";

    using var callbackServer = mode == ApiMode.FleetApi ? new CallbackServer(port) : null;
    shutdownServer = callbackServer;
    var serverTask = callbackServer?.StartAsync();

    AnsiConsole.WriteLine();
    AnsiConsole.MarkupLine("[bold]Authorization request:[/]");
    AnsiConsole.MarkupLineInterpolated($"  [blue]client_id[/]              {clientId}");
    AnsiConsole.MarkupLineInterpolated($"  [blue]redirect_uri[/]           {redirectUri}");
    AnsiConsole.MarkupLineInterpolated($"  [blue]response_type[/]          code");
    AnsiConsole.MarkupLineInterpolated($"  [blue]code_challenge_method[/]  S256");
    AnsiConsole.MarkupLineInterpolated($"  [blue]code_challenge[/]         {challenge[..30]}...");
    AnsiConsole.MarkupLineInterpolated($"  [blue]scope[/]                 {scopes}");
    AnsiConsole.MarkupLineInterpolated($"  [blue]state[/]                 {state}");
    if (!string.IsNullOrEmpty(audience))
        AnsiConsole.MarkupLineInterpolated($"  [blue]audience[/]              {audience}");
    AnsiConsole.MarkupLineInterpolated($"  [blue]url[/]                   {authorizeUrl}");
    AnsiConsole.WriteLine();

    if (AnsiConsole.Confirm("Open browser for Tesla authorization?"))
    {
        OpenBrowser(authorizeUrl);
    }
    else
    {
        AnsiConsole.MarkupLine("[yellow]Open this URL manually:[/]");
    }

    TokenResult? tokens = null;

    if (mode == ApiMode.FleetApi)
    {
        var callback = await AnsiConsole.Status()
            .Spinner(Spinner.Known.Dots)
            .SpinnerStyle(Style.Parse("yellow"))
            .StartAsync("Waiting for authorization...", async _ => await serverTask!);

        shutdownServer = null;

        if (callback.IsError)
        {
            if (callback.ErrorMessage?.Contains("timed out") == true)
            {
                AnsiConsole.MarkupLine("[yellow]Callback server timed out.[/]");
                AnsiConsole.MarkupLine("[yellow]Paste the authorization code from the URL manually:[/]");

                var code = AnsiConsole.Prompt(
                    new TextPrompt<string>("Authorization code:")
                        .PromptStyle(new Style(Color.Yellow)));

                var query = System.Web.HttpUtility.ParseQueryString(code);
                callback = new CallbackResult
                {
                    Code = query["code"] ?? code,
                    State = query["state"] ?? state,
                    Issuer = "",
                    IsError = false
                };
            }
            else
            {
                AnsiConsole.MarkupLineInterpolated($"[red]Authorization failed: {callback.ErrorMessage}[/]");
                return 1;
            }
        }

        if (callback.State != state)
        {
            AnsiConsole.MarkupLine("[red]CSRF state mismatch! Possible CSRF attack.[/]");
            return 1;
        }

        AnsiConsole.MarkupLine("[green]Authorization successful! Exchanging code for tokens...[/]");

        tokens = await oauthClient.ExchangeCodeAsync(
            clientId, clientSecret, callback.Code,
            verifier, redirectUri, audience, callback.Issuer);
    }
    else
    {
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine("[grey]Hint: After authenticating, look for the \"Having issues? Click here to try again\" link on the Tesla page — it contains the full redirect URL starting with [underline]tesla://auth/callback?code=...[/][/]");

        var pastedUrl = AnsiConsole.Prompt(

            new TextPrompt<string>("Paste the redirect URL from the Tesla page [grey](the tesla://auth/callback?code=... URL)[/]:"));
        var uri = new Uri(pastedUrl);
        var query = HttpUtility.ParseQueryString(uri.Query);
        var code = query["code"];
        var pastedState = query["state"];

        if (string.IsNullOrEmpty(code))
        {
            AnsiConsole.MarkupLine("[red]No authorization code found in the pasted URL.[/]");
            return 1;
        }

        if (pastedState != state)
        {
            AnsiConsole.MarkupLine("[red]CSRF state mismatch! Possible CSRF attack.[/]");
            return 1;
        }

        AnsiConsole.MarkupLine("[green]Authorization successful! Exchanging code for tokens via myteslamate.com...[/]");

        tokens = await AnsiConsole.Status()
            .Spinner(Spinner.Known.Dots)
            .SpinnerStyle(Style.Parse("yellow"))
            .StartAsync("Exchanging tokens...", async _ =>
                await oauthClient.ExchangeViaMyteslamateAsync(myteslamateSession!, pastedUrl));
    }

    tokens.Display();
    AnsiConsole.WriteLine();

    if (AnsiConsole.Confirm("Save tokens to file?"))
    {
        var prefix = AnsiConsole.Prompt(
            new TextPrompt<string>("File prefix:")
                .DefaultValue("tesla-tokens")
                .PromptStyle(new Style(Color.Green)));

        var timestamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        var path = $"{prefix}-{timestamp}.json";

        var payload = new { tokens.AccessToken, tokens.RefreshToken, ExpiresIn = tokens.ExpiresIn.ToString() };
        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(path, json);
        AnsiConsole.MarkupLineInterpolated($"[green]Saved to {path}[/]");
    }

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

static ApiMode SelectMode()
{
    AnsiConsole.WriteLine();
    return AnsiConsole.Prompt(
        new SelectionPrompt<ApiMode>()
            .Title("Select [green]API mode[/]:")
            .PageSize(3)
            .AddChoices(ApiMode.FleetApi, ApiMode.OwnerApi)
            .UseConverter(m => m switch
            {
                ApiMode.FleetApi => "Fleet API  (vehicle commands, telemetry, Partner Auth)",
                ApiMode.OwnerApi => "Owner API  (legacy owner-api, SSO tokens)",
                _ => ""
            }));
}

static AppConfig LoadConfig(string path, ApiMode mode)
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

    if (mode == ApiMode.OwnerApi)
        return config;

    if (string.IsNullOrEmpty(config.ClientId))
    {
        config.ClientId = AnsiConsole.Prompt(
            new TextPrompt<string>("Enter [green]Client ID[/]:")
                .PromptStyle(new Style(Color.Green)));
    }

    if (string.IsNullOrEmpty(config.ClientSecret))
    {
        config.ClientSecret = AnsiConsole.Prompt(
            new TextPrompt<string>("Enter [green]Client Secret[/]:")
                .Secret()
                .PromptStyle(new Style(Color.Green)));
    }

    if (string.IsNullOrEmpty(config.Audience))
    {
        config.Audience = AnsiConsole.Prompt(
            new TextPrompt<string>("Enter [green]Audience[/]:")
                .DefaultValue("https://fleet-api.prd.na.vn.cloud.tesla.com")
                .PromptStyle(new Style(Color.Green)));
    }

    return config;
}

static string EnvOrConfig(string key, string current)
{
    var env = Environment.GetEnvironmentVariable(key);
    return !string.IsNullOrEmpty(env) ? env : current;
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
    public string RedirectUri { get; set; } = "http://localhost:{port}/callback";
    public string Scopes { get; set; } =
        "openid offline_access vehicle_device_data vehicle_location vehicle_cmds vehicle_charging_cmds";
}

internal record AppConfigFile
{
    public AppConfig? Tesla { get; init; }
}

enum ApiMode { FleetApi, OwnerApi }

# Tesla Auth Redone — Implementation Plan

## Overview

A .NET 10 C# console application that securely generates Tesla Fleet API tokens
for use with TeslaMate. Uses OAuth 2.0 Authorization Code flow with PKCE
via the Tesla Developer App, with automatic redirect capture via a local HTTP
server.

## Architecture

```
┌────────────────────────────────────────────────────┐
│                   Program.cs                        │
│   (Build Spectre CLI, dispatch to AuthCommand)      │
└───────────────────┬────────────────────────────────┘
                    │
┌───────────────────▼────────────────────────────────┐
│               AuthCommand.cs                        │
│  - Load config (appsettings + env + CLI)            │
│  - Pick random port                                 │
│  - Generate PKCE verifier/challenge + CSRF state    │
│  - Start CallbackServer                             │
│  - Build authorize URL → open browser               │
│  - Show spinner "Waiting for authorization..."      │
│  - Exchange code for tokens                         │
│  - Display tokens with Spectre formatting            │
└───┬──────┬──────┬──────────────────┬───────────────┘
    │      │      │                  │
    ▼      ▼      ▼                  ▼
 Pkce.cs   OAuthClient.cs  CallbackServer.cs  TokenResult.cs
 (PKCE     (URL builder,   (HttpListener     (Model +
  util)     token exchange)  auto-capture)      display)
```

## Required Scopes (for TeslaMate)

See: [TeslaMate Fleet API Migration Guide](https://github.com/teslamate-org/teslamate/issues/5384)

| Scope | Required | Reason |
|---|---|---|
| `openid` | Yes | OpenID Connect |
| `offline_access` | Yes | Refresh token support |
| `vehicle_device_data` | Yes | Vehicle data & status |
| `vehicle_location` | **Yes** | **Missing → 403 "Unauthorized missing scopes vehicle_location"** |
| `vehicle_cmds` | Yes | Wake-up commands |
| `vehicle_charging_cmds` | Yes | Charging data |

## Configuration

Priority: CLI `-c` arg > `TESLA_*` env vars > `appsettings.json`

```json
{
  "Tesla": {
    "ClientId": "d678b8af-0755-48b4-96a1-e786bbf111b5",
    "ClientSecret": "ta-secret.q7y5iT5SC1Ef94%e",
    "Audience": "https://fleet-api.prd.na.vn.cloud.tesla.com",
    "RedirectUri": "http://127.0.0.1:{port}/callback",
    "Scopes": "openid offline_access vehicle_device_data vehicle_location vehicle_cmds vehicle_charging_cmds"
  }
}
```

Environment variable overrides:
- `TESLA_CLIENT_ID`
- `TESLA_CLIENT_SECRET`
- `TESLA_AUDIENCE`
- `TESLA_SCOPES`

## CLI Interface

```
TeslaAuthRedone [-d|--debug] [-c|--config <path>]

  -d, --debug         Print debug output
  -c, --config        Config file path (default: appsettings.json)
  --help              Show help
  --version           Show version
```

## Dependencies

| Package | Purpose |
|---|---|
| `Spectre.Console` | CLI framework, colored output, selection prompts |

Built-in .NET 10 APIs used:
- `System.Security.Cryptography` — PKCE SHA256
- `System.Net.HttpListener` — local HTTP server for redirect
- `System.Net.Http.HttpClient` — token exchange requests

## Component Specs

### `Program.cs`
- Entry point, creates `CommandApp`, adds `AuthCommand`, runs with args.

### `Commands/AuthCommand.cs`
- Parses `-d`/`--debug` and `-c`/`--config` settings
- Loads config from file + env var overrides
- Orchestrates the full auth flow:
  1. Display banner via Spectre
  2. Pick random available port
  3. Generate PKCE code verifier (32 bytes → base64url)
  4. SHA256 hash → base64url → code challenge
  5. Generate CSRF state (random 16 bytes → hex)
  6. Start CallbackServer on `http://127.0.0.1:{port}/`
  7. Build authorize URL via OAuthClient
  8. Open browser via `Process.Start` (cross-platform)
  9. Show `AnsiConsole.Status()` spinner
  10. CallbackServer captures the redirect
  11. Validate CSRF state
  12. Exchange code for tokens via OAuthClient
  13. Display tokens via TokenResult
  14. Shutdown

### `Auth/Pkce.cs`
- `static string GenerateCodeVerifier()` — 32 cryptorandom bytes → base64url
- `static string ComputeCodeChallenge(string verifier)` — SHA256 → base64url

### `Auth/OAuthClient.cs`
- `BuildAuthorizeUrl(...)` — constructs the full Tesla authorize URL
- `ExchangeCodeAsync(...)` — POST to token endpoint, returns TokenResult
- Detects CN issuer for China token endpoint switching
- Includes `audience` + `client_secret` in token request

### `Auth/CallbackServer.cs`
- Wraps `HttpListener` on `http://127.0.0.1:{port}/`
- `StartAsync(port)` → returns `Task<CallbackResult>`
- On redirect: captures `code`, `state`, `issuer` from query params
- Renders a simple "Authorization complete!" HTML response
- Timeout after 5 minutes
- `CallbackResult` has `Code`, `State`, `Issuer`, `Error`, `IsError`

### `Auth/TokenResult.cs`
- Properties: `AccessToken`, `RefreshToken`, `ExpiresIn` (as `HTime.Duration`)
- `Display()` — prints bordered Spectre-styled output

### `HTime.cs`
- Wraps `TimeSpan` as `HTime.Duration`
- `ToString()` formats like original Rust `htime`:
  - `0s` → `"less than a minute"`
  - `60s` → `"1 minute"`
  - `86400s` → `"1 day"`
  - `90061s` → `"1 day 1 minute 1 second"`
- Same test cases as the Rust original

## Project Structure

```
TeslaAuthRedone/
├── Plan.md
├── Program.cs
├── TeslaAuthRedone.csproj
├── appsettings.json
├── Commands/
│   └── AuthCommand.cs
├── Auth/
│   ├── Pkce.cs
│   ├── OAuthClient.cs
│   ├── CallbackServer.cs
│   └── TokenResult.cs
└── HTime.cs
```

## Implementation Order

1. `TeslaAuthRedone.csproj` — project config + NuGet
2. `HTime.cs` — duration formatting
3. `Auth/Pkce.cs` — PKCE utility
4. `Auth/TokenResult.cs` — token model
5. `Auth/CallbackServer.cs` — HTTP server
6. `Auth/OAuthClient.cs` — OAuth logic
7. `Commands/AuthCommand.cs` — CLI command + orchestration
8. `Program.cs` — entry point
9. `appsettings.json` — config template
10. Build & verify

## User Prerequisites (one-time, outside this tool)

Before using this tool, the Tesla Developer App must be fully set up:

1. **App registered** at https://developer.tesla.com with scopes above
2. **Redirect URI added**: `http://127.0.0.1:{port}/callback` (use any port; the tool picks a random one)
3. **Public key hosted** at `https://yourdomain.com/.well-known/appspecific/com.tesla.3p.public-key.pem`
4. **Partner registration** completed (one-time API call registering your domain)
5. **Virtual key enrolled** by visiting `https://tesla.com/_ak/yourdomain.com`

Without steps 3-5, the Fleet API will reject data requests even with valid tokens.

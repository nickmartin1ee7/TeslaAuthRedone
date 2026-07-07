# TeslaAuthRedone

A .NET CLI tool for securely generating Tesla Fleet API and Owner API tokens via OAuth 2.0 with PKCE.

## Features

- **Fleet API mode** – OAuth 2.0 + PKCE flow with a local callback server for automated token exchange
- **Owner API mode** – legacy token generation proxied through [myteslamate.com](https://www.myteslamate.com/tesla-token/)
- Interactive CLI with auto-open browser, config file & env-var support, and manual code fallback

## Usage

```
TeslaAuthRedone [options]
```

| Option                    | Description                          |
|---------------------------|--------------------------------------|
| `-d`, `--debug`           | Print debug output                   |
| `-c`, `--config <path>`   | Config file path (default: `appsettings.json`) |
| `--help`                  | Show help                            |
| `--version`               | Show version                         |

### Configuration

Settings are resolved (in priority order) from: environment variables → config file → interactive prompts.

| Env / JSON key          | Description            | Default |
|-------------------------|------------------------|---------|
| `TESLA_CLIENT_ID`       | OAuth client ID        | —       |
| `TESLA_CLIENT_SECRET`   | OAuth client secret    | —       |
| `TESLA_AUDIENCE`        | Audience URI           | `https://fleet-api.prd.na.vn.cloud.tesla.com` |
| `TESLA_SCOPES`          | Space-separated scopes | `openid offline_access vehicle_device_data vehicle_location vehicle_cmds vehicle_charging_cmds` |

Example `appsettings.json`:

```json
{
  "tesla": {
    "client_id": "your-client-id",
    "client_secret": "your-client-secret",
    "audience": "https://fleet-api.prd.na.vn.cloud.tesla.com",
    "scopes": "openid offline_access vehicle_device_data vehicle_cmds",
    "redirect_uri": "http://localhost:{port}/callback"
  }
}
```

The `{port}` placeholder in `redirect_uri` is replaced with the dynamic port (default `40000`).

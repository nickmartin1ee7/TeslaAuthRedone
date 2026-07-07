using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Web;

namespace TeslaAuthRedone.Auth;

public class OAuthClient
{
    private const string AuthorizeEndpoint = "https://auth.tesla.com/oauth2/v3/authorize";
    private const string TokenEndpoint = "https://auth.tesla.com/oauth2/v3/token";
    private const string TokenEndpointCn = "https://auth.tesla.cn/oauth2/v3/token";

    private static readonly HttpClient DefaultHttp = new()
    {
        Timeout = TimeSpan.FromSeconds(30)
    };

    private readonly HttpClient _http;

    public OAuthClient() : this(DefaultHttp) { }

    public OAuthClient(HttpClient http)
    {
        _http = http;
        _http.DefaultRequestHeaders.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json"));
    }

    public string BuildAuthorizeUrl(
        string clientId,
        string redirectUri,
        string codeChallenge,
        string state,
        string scopes,
        string? audience = null)
    {
        var query = HttpUtility.ParseQueryString("");
        query["client_id"] = clientId;
        query["redirect_uri"] = redirectUri;
        query["response_type"] = "code";
        query["code_challenge_method"] = "S256";
        query["code_challenge"] = codeChallenge;
        query["scope"] = scopes;
        query["state"] = state;

        if (!string.IsNullOrEmpty(audience))
            query["audience"] = audience;

        return $"{AuthorizeEndpoint}?{query}";
    }

    public async Task<TokenResult> ExchangeCodeAsync(
        string clientId,
        string? clientSecret,
        string code,
        string codeVerifier,
        string redirectUri,
        string? audience,
        string issuer)
    {
        var tokenUrl = issuer switch
        {
            "https://auth.tesla.cn" => TokenEndpointCn,
            _ => TokenEndpoint
        };

        var body = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = clientId,
            ["code"] = code,
            ["code_verifier"] = codeVerifier,
            ["redirect_uri"] = redirectUri,
        };

        if (!string.IsNullOrEmpty(clientSecret))
            body["client_secret"] = clientSecret;

        if (!string.IsNullOrEmpty(audience))
            body["audience"] = audience;

        var response = await _http.PostAsync(tokenUrl, new FormUrlEncodedContent(body));

        if (!response.IsSuccessStatusCode)
        {
            var errorBody = await response.Content.ReadAsStringAsync();

            TokenErrorResponse? errorResponse = null;
            try
            {
                errorResponse = JsonSerializer.Deserialize<TokenErrorResponse>(errorBody);
            }
            catch { }

            var message = errorResponse?.Error is not null
                ? $"Token exchange failed: {errorResponse.Error} ({errorResponse.ErrorDescription})"
                : $"Token exchange failed ({response.StatusCode}): {errorBody}";

            throw new InvalidOperationException(message);
        }

        var result = await response.Content.ReadFromJsonAsync<TokenExchangeResponse>()
            ?? throw new InvalidOperationException("Empty token exchange response");

        if (string.IsNullOrEmpty(result.AccessToken))
            throw new InvalidOperationException("No access_token in response");

        if (string.IsNullOrEmpty(result.RefreshToken))
            throw new InvalidOperationException("No refresh_token in response");

        return new TokenResult
        {
            AccessToken = result.AccessToken,
            RefreshToken = result.RefreshToken,
            ExpiresIn = TimeSpan.FromSeconds(result.ExpiresIn)
        };
    }

    public async Task<MyteslamateSession> PrepareMyteslamateSessionAsync()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            "https://www.myteslamate.com/tesla-token/");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/html"));

        var response = await _http.SendAsync(request);
        var html = await response.Content.ReadAsStringAsync();

        var codeVerifier = ExtractHiddenValue(html, "code_verifier");
        var codeChallenge = ExtractHiddenValue(html, "code_challenge");
        var state = ExtractHiddenValue(html, "state");
        var cookieValues = new List<string>();
        foreach (var header in response.Headers.TryGetValues("Set-Cookie", out var cookies) ? cookies : [])
        {
            var firstEq = header.IndexOf('=');
            if (firstEq < 0) continue;
            var name = header[..firstEq];
            var rest = header[(firstEq + 1)..];
            var value = rest.Split(';')[0];
            cookieValues.Add($"{name}={value}");
        }
        var cookie = string.Join("; ", cookieValues);

        return new MyteslamateSession(cookie, codeVerifier, codeChallenge, state);
    }

    public async Task<TokenResult> ExchangeViaMyteslamateAsync(
        MyteslamateSession session, string webUrl)
    {
        var formData = new Dictionary<string, string>
        {
            ["go"] = "login",
            ["code_verifier"] = session.CodeVerifier,
            ["code_challenge"] = session.CodeChallenge,
            ["state"] = session.State,
            ["weburl"] = webUrl
        };

        var url = "https://www.myteslamate.com/tesla-token/";

        using var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            CookieContainer = new CookieContainer(),
        };
        using var http = new HttpClient(handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromSeconds(30),
        };

        var response = await http.SendAsync(BuildMyteslamatePost(url, formData));
        if (response.StatusCode == HttpStatusCode.RedirectKeepVerb)
            response = await http.SendAsync(BuildMyteslamatePost(url, formData));

        var html = await response.Content.ReadAsStringAsync();

        if (!html.Contains("Here are your tokens"))
        {
            var errorMatch = Regex.Match(html,
                @"<p[^>]*class=""[^""]*has-accent-color[^""]*""[^>]*>\s*(.*?)\s*</p>",
                RegexOptions.Singleline);
            if (errorMatch.Success)
                throw new InvalidOperationException($"Token exchange failed: {errorMatch.Groups[1].Value}");

            if (html.Contains("Invalid Grant"))
                throw new InvalidOperationException("Token exchange failed: invalid grant. The auth code may have expired.");

            throw new InvalidOperationException("Token exchange failed: unexpected response from myteslamate proxy.");
        }

        var accessToken = ExtractHtmlPreContent(html, "Access token:");
        var refreshToken = ExtractHtmlPreContent(html, "Refresh token:");

        return new TokenResult
        {
            AccessToken = accessToken,
            RefreshToken = refreshToken,
            ExpiresIn = GetExpiresInFromJwt(accessToken)
        };
    }

    private static HttpRequestMessage BuildMyteslamatePost(string url, Dictionary<string, string> formData)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new FormUrlEncodedContent(formData)
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/html"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/xhtml+xml"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/xml", 0.9));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*", 0.8));
        request.Headers.TryAddWithoutValidation("Accept-Language", "en-US,en;q=0.5");
        request.Headers.TryAddWithoutValidation("Origin", "https://www.myteslamate.com");
        request.Headers.Referrer = new Uri(url);
        request.Headers.TryAddWithoutValidation("User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:152.0) Gecko/20100101 Firefox/152.0");
        return request;
    }

    private static string ExtractHiddenValue(string html, string name)
    {
        var pattern = $"<input[^>]*name=\"{name}\"[^>]*value=\"([^\"]+)\"";
        var match = Regex.Match(html, pattern);
        return match.Success
            ? match.Groups[1].Value
            : throw new InvalidOperationException($"Could not extract hidden field '{name}' from myteslamate page.");
    }

    private static string ExtractHtmlPreContent(string html, string label)
    {
        var pattern = $"<p>{Regex.Escape(label)}</p>\\s*<pre>(.+?)</pre>";
        var match = Regex.Match(html, pattern, RegexOptions.Singleline);
        return match.Success
            ? match.Groups[1].Value
            : throw new InvalidOperationException($"Could not extract '{label}' from myteslamate response.");
    }

    private static HTime GetExpiresInFromJwt(string jwt)
    {
        var parts = jwt.Split('.');
        if (parts.Length < 2)
            return TimeSpan.FromHours(8);

        var payload = parts[1];
        var padLen = payload.Length % 4;
        var padded = padLen switch
        {
            2 => payload + "==",
            3 => payload + "=",
            _ => payload
        };

        var bytes = Convert.FromBase64String(padded);
        var json = Encoding.UTF8.GetString(bytes);
        var doc = JsonDocument.Parse(json);

        if (!doc.RootElement.TryGetProperty("exp", out var expProp))
            return TimeSpan.FromHours(8);

        var exp = expProp.GetInt64();
        var expiry = DateTimeOffset.FromUnixTimeSeconds(exp);
        var remaining = expiry - DateTimeOffset.UtcNow;

        return remaining > TimeSpan.Zero ? remaining : TimeSpan.FromHours(8);
    }

    private record TokenExchangeResponse
    {
        [JsonPropertyName("access_token")]
        public string? AccessToken { get; init; }

        [JsonPropertyName("refresh_token")]
        public string? RefreshToken { get; init; }

        [JsonPropertyName("expires_in")]
        public int ExpiresIn { get; init; }

        [JsonPropertyName("token_type")]
        public string? TokenType { get; init; }
    }

    private record TokenErrorResponse
    {
        [JsonPropertyName("error")]
        public string? Error { get; init; }

        [JsonPropertyName("error_description")]
        public string? ErrorDescription { get; init; }
    }
}

public record MyteslamateSession(string Cookie, string CodeVerifier, string CodeChallenge, string State);

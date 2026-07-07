using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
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

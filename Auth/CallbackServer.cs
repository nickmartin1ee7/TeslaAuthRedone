using System.Net;
using System.Text;

namespace TeslaAuthRedone.Auth;

public record CallbackResult
{
    public required string Code { get; init; }
    public required string State { get; init; }
    public required string Issuer { get; init; }
    public bool IsError { get; init; }
    public string? ErrorMessage { get; init; }
}

public class CallbackServer : IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly int _port;
    private readonly CancellationTokenSource _cts = new();
    private const int TimeoutMinutes = 5;

    public int Port => _port;

    public CallbackServer(int port)
    {
        _port = port;
        _listener.Prefixes.Add($"http://127.0.0.1:{_port}/");
        _listener.Prefixes.Add($"http://localhost:{_port}/");
    }

    public async Task<CallbackResult> StartAsync()
    {
        _listener.Start();
        _cts.CancelAfter(TimeSpan.FromMinutes(TimeoutMinutes));

        try
        {
            var context = await _listener.GetContextAsync().WaitAsync(_cts.Token);
            return await HandleRequest(context);
        }
        catch (OperationCanceledException)
        {
            return new CallbackResult
            {
                Code = "",
                State = "",
                Issuer = "",
                IsError = true,
                ErrorMessage = $"Callback timed out after {TimeoutMinutes} minutes"
            };
        }
    }

    private static async Task<CallbackResult> HandleRequest(HttpListenerContext context)
    {
        var query = context.Request.QueryString;
        var code = query["code"];
        var state = query["state"];
        var issuer = query["issuer"];
        var error = query["error"];

        var result = new CallbackResult
        {
            Code = code ?? "",
            State = state ?? "",
            Issuer = issuer ?? "",
            IsError = error is not null,
            ErrorMessage = error
        };

        var html = result.IsError
            ? RenderErrorPage(result.ErrorMessage ?? "Unknown error")
            : RenderSuccessPage();

        var buffer = Encoding.UTF8.GetBytes(html);
        context.Response.ContentType = "text/html; charset=utf-8";
        context.Response.ContentLength64 = buffer.Length;
        context.Response.StatusCode = 200;
        await context.Response.OutputStream.WriteAsync(buffer);
        context.Response.OutputStream.Close();

        return result;
    }

    private static string RenderSuccessPage()
    {
        return """
        <!DOCTYPE html>
        <html>
        <head><title>Authorization Complete</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
                 display: flex; align-items: center; justify-content: center;
                 height: 100vh; margin: 0; background: #f5f5f5; }
          .card { text-align: center; padding: 48px; border-radius: 16px;
                  background: #fff; box-shadow: 0 8px 32px rgba(0,0,0,0.1); }
          .check { font-size: 64px; margin-bottom: 16px; }
          h1 { margin: 0 0 8px; font-size: 24px; color: #1a1a1a; }
          p { margin: 0; color: #666; }
        </style></head>
        <body>
          <div class="card">
            <div class="check">&#10004;</div>
            <h1>Authorization Complete</h1>
            <p>You may close this tab and return to Tesla Auth.</p>
          </div>
        </body>
        </html>
        """;
    }

    private static string RenderErrorPage(string error)
    {
        return """
        <!DOCTYPE html>
        <html>
        <head><title>Authorization Error</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
                 display: flex; align-items: center; justify-content: center;
                 height: 100vh; margin: 0; background: #f5f5f5; }
          .card { text-align: center; padding: 48px; border-radius: 16px;
                  background: #fff; box-shadow: 0 8px 32px rgba(0,0,0,0.1); }
          .x { font-size: 64px; margin-bottom: 16px; }
          h1 { margin: 0 0 8px; font-size: 24px; color: #b91c1c; }
          p { margin: 0; color: #666; }
        </style></head>
        <body>
          <div class="card">
            <div class="x">&#10008;</div>
            <h1>Authorization Error</h1>
            <p>__ERROR__</p>
          </div>
        </body>
        </html>
        """.Replace("__ERROR__", error);
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        ((IDisposable)_listener).Dispose();
        _cts.Dispose();
    }
}

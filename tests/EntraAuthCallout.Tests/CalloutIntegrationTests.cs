using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NATS.NKeys;
using Xunit;

namespace EntraAuthCallout.Tests;

public sealed class CalloutIntegrationTests
{
    [NatsServerFact]
    public async Task EncryptedCalloutEnforcesRolesPermissionsAndTokenExpiry()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = deadline.Token;
        using var tokens = new TokenFixture();
        using var signingKey = KeyPair.CreatePair(PrefixByte.Account);
        using var encryptionKey = KeyPair.CreatePair(PrefixByte.Curve);
        var password = Guid.NewGuid().ToString("N");
        var secrets = Directory.CreateTempSubdirectory("entra-callout-tests-");
        var signingPath = Path.Combine(secrets.FullName, "signing.nk");
        var encryptionPath = Path.Combine(secrets.FullName, "encryption.nk");
        var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("NATS_SERVER_PATH") ?? "nats-server")
        {
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
        };
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "nats-server.conf"));
        start.ArgumentList.Add("-p");
        start.ArgumentList.Add("-1");
        start.Environment["CALLOUT_ISSUER"] = signingKey.GetPublicKey();
        start.Environment["CALLOUT_XKEY"] = encryptionKey.GetPublicKey();
        start.Environment["CALLOUT_PASSWORD"] = password;
        using var server = new Process { StartInfo = start, EnableRaisingEvents = true };
        var ready = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverLog = new StringBuilder();
        server.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is not { } line) return;
            lock (serverLog) serverLog.AppendLine(line);
            var match = Regex.Match(line, @"Listening for client connections on 127\.0\.0\.1:(\d+)");
            if (match.Success) ready.TrySetResult(int.Parse(match.Groups[1].Value));
        };
        server.Exited += (_, _) => ready.TrySetException(
            new InvalidOperationException($"NATS server exited with code {server.ExitCode}."));
        Assert.True(server.Start());
        server.BeginErrorReadLine();
        try
        {
            var port = await ready.Task.WaitAsync(ct);
            await File.WriteAllTextAsync(signingPath, signingKey.GetSeed(), ct);
            await File.WriteAllTextAsync(encryptionPath, encryptionKey.GetSeed(), ct);
            var settings = AuthenticationTests.CreateOptions();
            settings.Url = $"nats://127.0.0.1:{port}";
            settings.Password = password;
            settings.SigningSeedFile = signingPath;
            settings.EncryptionSeedFile = encryptionPath;
            var workerLog = new ReadyLogger();
            using var worker = new CalloutWorker(tokens.CreateValidator(), Options.Create(settings),
                NullLoggerFactory.Instance, workerLog);
            await worker.StartAsync(ct);
            try
            {
                var execution = worker.ExecuteTask ?? throw new InvalidOperationException("Worker did not start.");
                var first = await Task.WhenAny(workerLog.Ready.Task, execution).WaitAsync(ct);
                if (first == execution) await execution;
                await workerLog.Ready.Task.WaitAsync(ct);

                using var publisher = await RawClient.OpenAsync(port, tokens.CreateToken(), ct);
                Assert.Equal("PONG", await publisher.ReadResultAsync(ct));
                using var subscriber = await RawClient.OpenAsync(port,
                    tokens.CreateToken(configureClaims: c => c["roles"] = new[] { "Nats.Subscriber" }), ct);
                Assert.Equal("PONG", await subscriber.ReadResultAsync(ct));
                await subscriber.SendAsync("SUB events.> 1\r\nPING\r\n", ct);
                Assert.Equal("PONG", await subscriber.ReadResultAsync(ct));
                await publisher.SendAsync("PUB events.created 2\r\nok\r\nPING\r\n", ct);
                Assert.Equal("PONG", await publisher.ReadResultAsync(ct));
                Assert.Equal("MSG events.created 1 2", await subscriber.ReadResultAsync(ct));
                Assert.Equal("ok", await subscriber.ReadResultAsync(ct));

                await publisher.SendAsync("SUB events.> 2\r\n", ct);
                Assert.Contains("Permissions Violation", await publisher.ReadResultAsync(ct));
                await subscriber.SendAsync("PUB events.created 2\r\nno\r\n", ct);
                Assert.Contains("Permissions Violation", await subscriber.ReadResultAsync(ct));
                await publisher.SendAsync("PUB private.secret 2\r\nno\r\n", ct);
                Assert.Contains("Permissions Violation", await publisher.ReadResultAsync(ct));

                foreach (var token in new[]
                {
                "invalid-token",
                tokens.CreateToken(configureClaims: c => c["roles"] = new[] { "Unmapped" }),
                tokens.CreateToken(d => d.Audience = "different-api"),
            })
                {
                    using var denied = await RawClient.OpenAsync(port, token, ct);
                    Assert.StartsWith("-ERR", await denied.ReadResultAsync(ct));
                }

                using var expiring = await RawClient.OpenAsync(port,
                    tokens.CreateToken(d => d.Expires = DateTime.UtcNow.AddSeconds(3)), ct);
                Assert.Equal("PONG", await expiring.ReadResultAsync(ct));
                Assert.Contains("Expired", await expiring.ReadResultAsync(ct), StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                await worker.StopAsync(CancellationToken.None);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            string log;
            lock (serverLog) log = serverLog.ToString();
            throw new InvalidOperationException($"NATS integration failed. Server log:\n{log}", ex);
        }
        finally
        {
            if (!server.HasExited) server.Kill(entireProcessTree: true);
            await server.WaitForExitAsync(CancellationToken.None);
            File.Delete(signingPath);
            File.Delete(encryptionPath);
            secrets.Delete();
        }
    }

    private sealed class ReadyLogger : ILogger<CalloutWorker>
    {
        public TaskCompletionSource Ready { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (formatter(state, exception).StartsWith("Entra auth callout is ready", StringComparison.Ordinal))
                Ready.TrySetResult();
        }
    }

    private sealed class RawClient(TcpClient client, StreamReader reader, StreamWriter writer) : IDisposable
    {
        public static async Task<RawClient> OpenAsync(int port, string token, CancellationToken ct)
        {
            var client = new TcpClient();
            try
            {
                await client.ConnectAsync("127.0.0.1", port, ct);
                var reader = new StreamReader(client.GetStream(), Encoding.UTF8, leaveOpen: true);
                var writer = new StreamWriter(client.GetStream(), new UTF8Encoding(false), leaveOpen: true)
                { AutoFlush = true };
                var raw = new RawClient(client, reader, writer);
                Assert.StartsWith("INFO ", await raw.ReadResultAsync(ct));
                await raw.SendAsync($"CONNECT {JsonSerializer.Serialize(new { auth_token = token, verbose = false })}\r\nPING\r\n", ct);
                return raw;
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        public async Task SendAsync(string text, CancellationToken ct) =>
            await writer.WriteAsync(text.AsMemory(), ct);

        public async Task<string> ReadResultAsync(CancellationToken ct)
        {
            while (true)
            {
                var line = await reader.ReadLineAsync(ct)
                    ?? throw new EndOfStreamException("NATS closed the connection.");
                if (line == "PING") { await SendAsync("PONG\r\n", ct); continue; }
                if (line == "+OK") continue;
                return line;
            }
        }

        public void Dispose()
        {
            writer.Dispose();
            reader.Dispose();
            client.Dispose();
        }
    }
}

public sealed class NatsServerFactAttribute : FactAttribute
{
    public NatsServerFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("NATS_SERVER_PATH")))
            Skip = "Set NATS_SERVER_PATH to a nats-server executable to run the real-server test.";
    }
}

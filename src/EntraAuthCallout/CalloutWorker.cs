using Microsoft.Extensions.Options;
using NATS.Client.Core;
using NATS.Jwt;
using NATS.NKeys;

namespace EntraAuthCallout;

public sealed class CalloutWorker(
    EntraTokenValidator validator,
    IOptions<CalloutOptions> options,
    ILoggerFactory loggerFactory,
    ILogger<CalloutWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var settings = options.Value;
        using var signingKey = KeyPair.FromSeed((await File.ReadAllTextAsync(settings.SigningSeedFile, stoppingToken)).Trim());
        using var encryptionKey = KeyPair.FromSeed((await File.ReadAllTextAsync(settings.EncryptionSeedFile, stoppingToken)).Trim());
        if (signingKey.Prefix != PrefixByte.Account || encryptionKey.Prefix != PrefixByte.Curve)
            throw new InvalidOperationException("Callout requires an account signing seed and a curve encryption seed.");

        await validator.WarmUpAsync(stoppingToken);
        await using var connection = new NatsConnection(new NatsOpts
        {
            Url = settings.Url,
            Name = "entra-auth-callout",
            LoggerFactory = loggerFactory,
            AuthOpts = new NatsAuthOpts { Username = settings.Username, Password = settings.Password },
        });
        var authorizer = new EntraAuthorizer(validator, options, signingKey,
            loggerFactory.CreateLogger<EntraAuthorizer>());
        var protocol = new CalloutProtocol(encryptionKey, authorizer);
        await connection.ConnectAsync();
        await using var subscription = await connection.SubscribeCoreAsync<byte[]>(
            "$SYS.REQ.USER.AUTH", queueGroup: "entra-auth-callout", cancellationToken: stoppingToken);
        await connection.PingAsync(stoppingToken);
        logger.LogInformation("Entra auth callout is ready for account {Account}.", settings.TargetAccount);
        try
        {
            await foreach (var message in subscription.Msgs.ReadAllAsync(stoppingToken))
            {
                if (string.IsNullOrEmpty(message.ReplyTo) || message.Data is null
                    || message.Headers is null
                    || !message.Headers.TryGetValue("Nats-Server-Xkey", out var serverXKey)
                    || serverXKey.Count != 1)
                {
                    logger.LogWarning("Rejected callout: missing payload, reply subject, or server encryption key.");
                    continue;
                }

                byte[] response;
                try
                {
                    response = await protocol.ProcessAsync(message.Data, serverXKey.ToString(), stoppingToken);
                }
                catch (Exception ex) when (ex is NatsJwtException or NKeysException or ArgumentException)
                {
                    logger.LogWarning("Rejected invalid callout ({ErrorType}).", ex.GetType().Name);
                    continue;
                }
                await message.ReplyAsync(response, cancellationToken: stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            logger.LogInformation("Stopping Entra auth callout.");
        }
    }
}

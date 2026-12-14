using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using NATS.Jwt;
using NATS.Jwt.Models;
using NATS.NKeys;

namespace EntraAuthCallout;

public sealed record AuthorizationResult(string Token, int ErrorCode = 0, string ErrorMessage = "");

public sealed class EntraAuthorizer(
    EntraTokenValidator validator,
    IOptions<CalloutOptions> options,
    KeyPair signingKey,
    ILogger<EntraAuthorizer> logger)
{
    private readonly CalloutOptions _options = options.Value;

    public async ValueTask<AuthorizationResult> AuthorizeAsync(
        NatsAuthorizationRequest request, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(_options.RequestTimeoutSeconds));
        ValidatedIdentity identity;
        try
        {
            identity = await validator.ValidateAsync(request.NatsConnectOptions.Token, timeout.Token);
        }
        catch (SecurityTokenException)
        {
            logger.LogInformation("Authorization denied: invalid Entra access token.");
            return Denied();
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidOperationException)
        {
            logger.LogError("Authorization denied: identity metadata unavailable ({ErrorType}).", ex.GetType().Name);
            return Denied();
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogWarning("Authorization denied: token validation timed out.");
            return Denied();
        }

        var permissions = identity.Roles
            .Where(_options.Roles.ContainsKey).Select(role => _options.Roles[role]).ToArray();
        if (permissions.Length == 0)
        {
            logger.LogInformation("Authorization denied: no mapped app role.");
            return Denied();
        }

        var now = DateTimeOffset.UtcNow;
        var expires = identity.ExpiresAt < now.AddSeconds(_options.MaxSessionSeconds)
            ? identity.ExpiresAt : now.AddSeconds(_options.MaxSessionSeconds);
        if (expires <= now)
        {
            logger.LogInformation("Authorization denied: access token expired.");
            return Denied();
        }

        var user = NatsJwt.NewUserClaims(request.UserNKey);
        user.Name = identity.ObjectId;
        user.Audience = _options.TargetAccount;
        user.Expires = expires;
        user.User.Pub = CreatePermission(permissions.SelectMany(p => p.Publish));
        user.User.Sub = CreatePermission(permissions.SelectMany(p => p.Subscribe));
        return new AuthorizationResult(NatsJwt.EncodeUserClaims(user, signingKey));
    }

    public ValueTask<string> SignResponseAsync(
        NatsAuthorizationResponseClaims response, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        response.Expires = DateTimeOffset.UtcNow.AddSeconds(_options.RequestTimeoutSeconds);
        return ValueTask.FromResult(NatsJwt.EncodeAuthorizationResponseClaims(response, signingKey));
    }

    private static NatsPermission CreatePermission(IEnumerable<string> subjects)
    {
        var allow = subjects.Distinct(StringComparer.Ordinal).ToList();
        // NATS interprets an empty allow list as unrestricted, not as deny-all.
        return allow.Count == 0
            ? new NatsPermission { Deny = [">"] }
            : new NatsPermission { Allow = allow };
    }

    private static AuthorizationResult Denied() => new("", 401, "Access denied");
}

using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace EntraAuthCallout;

public sealed record ValidatedIdentity(string ObjectId, DateTimeOffset ExpiresAt, string[] Roles);

public sealed class EntraTokenValidator(
    IOptions<EntraOptions> options,
    IConfigurationManager<OpenIdConnectConfiguration> configurationManager)
{
    private readonly EntraOptions _options = options.Value;
    private readonly JsonWebTokenHandler _handler = new() { MapInboundClaims = false, MaximumTokenSizeInBytes = 32768 };

    public async Task WarmUpAsync(CancellationToken cancellationToken) =>
        await configurationManager.GetConfigurationAsync(cancellationToken);

    public async Task<ValidatedIdentity> ValidateAsync(string token, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(token) || !_handler.CanReadToken(token))
            throw new SecurityTokenValidationException("A valid Entra access token is required.");

        var configuration = await configurationManager.GetConfigurationAsync(cancellationToken).WaitAsync(cancellationToken);
        var result = await ValidateWithConfigurationAsync(token, configuration);
        if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            configurationManager.RequestRefresh();
            configuration = await configurationManager.GetConfigurationAsync(cancellationToken).WaitAsync(cancellationToken);
            result = await ValidateWithConfigurationAsync(token, configuration);
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (!result.IsValid)
            throw new SecurityTokenValidationException("Entra access token validation failed.");

        var identity = result.ClaimsIdentity;
        var objectId = identity.FindFirst("oid")?.Value;
        if (identity.FindFirst("tid")?.Value != _options.TenantId
            || identity.FindFirst("ver")?.Value != "2.0"
            || !Guid.TryParse(objectId, out _)
            || !IsAccessToken(identity))
            throw new SecurityTokenValidationException("Required Entra access token claims are missing or invalid.");

        return new ValidatedIdentity(objectId,
            new DateTimeOffset(result.SecurityToken.ValidTo, TimeSpan.Zero),
            identity.FindAll("roles").Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray());
    }

    private Task<TokenValidationResult> ValidateWithConfigurationAsync(
        string token, OpenIdConnectConfiguration configuration) =>
        _handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = _options.Issuer,
            ValidateAudience = true,
            ValidAudience = _options.Audience,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.Zero,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = configuration.SigningKeys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        });

    private static bool IsAccessToken(ClaimsIdentity identity) =>
        identity.FindFirst("idtyp")?.Value == "app"
        || !string.IsNullOrWhiteSpace(identity.FindFirst("scp")?.Value);
}

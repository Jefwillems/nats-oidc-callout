using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace NatsOidcCallout;

public sealed record ValidatedIdentity(string Subject, DateTimeOffset ExpiresAt, string[] Roles);

public sealed class OidcTokenValidator(
    IOptions<OidcOptions> options,
    IConfigurationManager<OpenIdConnectConfiguration> configurationManager)
{
    private const int MaxSubjectLength = 256;
    private readonly OidcOptions _options = options.Value;
    private readonly JsonWebTokenHandler _handler = new() { MapInboundClaims = false, MaximumTokenSizeInBytes = 32768 };

    public async Task WarmUpAsync(CancellationToken cancellationToken) =>
        await configurationManager.GetConfigurationAsync(cancellationToken);

    public async Task<ValidatedIdentity> ValidateAsync(string token, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(token) || !_handler.CanReadToken(token))
            throw new SecurityTokenValidationException("A valid JWT access token is required.");

        var configuration = await configurationManager.GetConfigurationAsync(cancellationToken).WaitAsync(cancellationToken);
        var result = await ValidateWithConfigurationAsync(token, configuration);
        if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            configurationManager.RequestRefresh();
            configuration = await configurationManager.GetConfigurationAsync(cancellationToken).WaitAsync(cancellationToken);
            result = await ValidateWithConfigurationAsync(token, configuration);
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
            throw new SecurityTokenValidationException("Access token validation failed.");

        using var payload = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
        var claims = payload.RootElement;

        var subject = TryGetClaim(claims, _options.SubjectClaim, out var subjectClaim)
            && subjectClaim.ValueKind == JsonValueKind.String ? subjectClaim.GetString() : null;
        if (string.IsNullOrWhiteSpace(subject) || subject.Length > MaxSubjectLength
            || !_options.RequiredClaims.All(required => ClaimValues(claims, required.Key).Contains(required.Value))
            || _options.RequireAnyClaim.Length > 0
                && !_options.RequireAnyClaim.Any(name => ClaimValues(claims, name).Any(v => !string.IsNullOrWhiteSpace(v))))
            throw new SecurityTokenValidationException("Required access token claims are missing or invalid.");

        return new ValidatedIdentity(subject,
            new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero),
            Roles(claims).Distinct(StringComparer.Ordinal).ToArray());
    }

    private IEnumerable<string> Roles(JsonElement claims)
    {
        var values = ClaimValues(claims, _options.RolesClaim);
        return string.IsNullOrEmpty(_options.RolesClaimSeparator)
            ? values.Where(v => v.Length > 0)
            : values.SelectMany(v => v.Split(_options.RolesClaimSeparator,
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    private static IEnumerable<string> ClaimValues(JsonElement claims, string name)
    {
        if (!TryGetClaim(claims, name, out var claim))
            return [];
        return claim.ValueKind == JsonValueKind.Array
            ? claim.EnumerateArray().Select(ScalarValue).OfType<string>().ToArray()
            : ScalarValue(claim) is { } value ? [value] : [];
    }

    private static string? ScalarValue(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => element.GetRawText(),
        _ => null,
    };

    // An exact top-level name wins, so URL-style claim names containing dots (e.g. Auth0 namespaced
    // claims) work; otherwise the name is treated as a path into nested objects.
    private static bool TryGetClaim(JsonElement claims, string name, out JsonElement value)
    {
        if (claims.TryGetProperty(name, out value))
            return true;

        value = claims;
        foreach (var segment in name.Split('.'))
        {
            if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty(segment, out value))
                return false;
        }

        return true;
    }

    private Task<TokenValidationResult> ValidateWithConfigurationAsync(
        string token, OpenIdConnectConfiguration configuration) =>
        _handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuers = _options.EffectiveIssuers,
            ValidateAudience = true,
            ValidAudiences = _options.Audiences,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(_options.ClockSkewSeconds),
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = configuration.SigningKeys,
            ValidAlgorithms = _options.EffectiveAlgorithms,
            ValidTypes = _options.ValidTokenTypes.Length > 0 ? _options.ValidTokenTypes : null,
        });
}

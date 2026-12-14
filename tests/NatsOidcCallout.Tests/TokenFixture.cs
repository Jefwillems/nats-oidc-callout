using System.Security.Cryptography;
using NatsOidcCallout;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace NatsOidcCallout.Tests;

public sealed class TokenFixture : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);
    public const string TenantId = "11111111-2222-3333-4444-555555555555";
    public const string Audience = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    // Mirrors the Microsoft Entra ID preset documented in the README.
    public OidcOptions Options { get; } = new()
    {
        Authority = $"https://login.microsoftonline.com/{TenantId}/v2.0",
        Audiences = [Audience],
        SubjectClaim = "oid",
        RequiredClaims = new(StringComparer.Ordinal) { ["tid"] = TenantId, ["ver"] = "2.0" },
        RequireAnyClaim = ["scp", "idtyp"],
    };

    public RsaSecurityKey Key => new(_rsa) { KeyId = "test-key" };

    public OidcTokenValidator CreateValidator(IConfigurationManager<OpenIdConnectConfiguration>? manager = null) =>
        new(Microsoft.Extensions.Options.Options.Create(Options),
            manager ?? new StaticConfigurationManager<OpenIdConnectConfiguration>(Configuration(Key)));

    public static OpenIdConnectConfiguration Configuration(SecurityKey key)
    {
        var configuration = new OpenIdConnectConfiguration();
        configuration.SigningKeys.Add(key);
        return configuration;
    }

    public string CreateToken(
        Action<SecurityTokenDescriptor>? configure = null,
        Action<Dictionary<string, object>>? configureClaims = null)
    {
        var claims = new Dictionary<string, object>
        {
            ["tid"] = TenantId,
            ["ver"] = "2.0",
            ["oid"] = "01234567-89ab-cdef-0123-456789abcdef",
            ["idtyp"] = "app",
            ["roles"] = new[] { "Nats.Publisher" },
        };
        configureClaims?.Invoke(claims);
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Options.Authority,
            Audience = Audience,
            IssuedAt = DateTime.UtcNow.AddMinutes(-2),
            NotBefore = DateTime.UtcNow.AddMinutes(-1),
            Expires = DateTime.UtcNow.AddMinutes(10),
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.RsaSha256),
            Claims = claims,
        };
        configure?.Invoke(descriptor);
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
    }

    public void Dispose() => _rsa.Dispose();
}

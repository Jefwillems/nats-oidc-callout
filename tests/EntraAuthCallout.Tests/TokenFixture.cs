using System.Security.Cryptography;
using EntraAuthCallout;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace EntraAuthCallout.Tests;

public sealed class TokenFixture : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);
    public EntraOptions Options { get; } = new()
    {
        TenantId = "11111111-2222-3333-4444-555555555555",
        Audience = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    };

    public RsaSecurityKey Key => new(_rsa) { KeyId = "test-key" };

    public EntraTokenValidator CreateValidator(IConfigurationManager<OpenIdConnectConfiguration>? manager = null) =>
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
            ["tid"] = Options.TenantId,
            ["ver"] = "2.0",
            ["oid"] = "01234567-89ab-cdef-0123-456789abcdef",
            ["idtyp"] = "app",
            ["roles"] = new[] { "Nats.Publisher" },
        };
        configureClaims?.Invoke(claims);
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Options.Issuer,
            Audience = Options.Audience,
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

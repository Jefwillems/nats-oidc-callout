using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using NATS.Jwt;
using NATS.Jwt.Models;
using NATS.NKeys;
using Xunit;

namespace NatsOidcCallout.Tests;

public sealed class AuthenticationTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidatesApplicationAndDelegatedAccessTokens(bool delegated)
    {
        using var tokens = new TokenFixture();
        var token = tokens.CreateToken(configureClaims: claims =>
        {
            if (delegated)
            {
                claims.Remove("idtyp");
                claims["scp"] = "Nats.Connect";
            }
        });
        var identity = await tokens.CreateValidator().ValidateAsync(token, default);
        Assert.Equal("01234567-89ab-cdef-0123-456789abcdef", identity.Subject);
        Assert.Equal(["Nats.Publisher"], identity.Roles);
    }

    [Theory]
    [InlineData("audience")]
    [InlineData("audience-slash")]
    [InlineData("issuer")]
    [InlineData("tenant")]
    [InlineData("version")]
    [InlineData("expired")]
    [InlineData("future")]
    [InlineData("no-expiry")]
    [InlineData("unsigned")]
    [InlineData("signature")]
    [InlineData("id-token")]
    [InlineData("no-object-id")]
    [InlineData("numeric-subject")]
    [InlineData("algorithm")]
    [InlineData("malformed")]
    [InlineData("empty")]
    public async Task RejectsInvalidTokens(string scenario)
    {
        using var tokens = new TokenFixture();
        using var otherRsa = RSA.Create(2048);
        var token = tokens.CreateToken(descriptor =>
        {
            switch (scenario)
            {
                case "audience": descriptor.Audience = "other-api"; break;
                case "audience-slash": descriptor.Audience = TokenFixture.Audience + "/"; break;
                case "issuer": descriptor.Issuer = "https://example.invalid/v2.0"; break;
                case "expired": descriptor.Expires = DateTime.UtcNow.AddSeconds(-1); break;
                case "future": descriptor.NotBefore = DateTime.UtcNow.AddMinutes(1); break;
                case "no-expiry": descriptor.Expires = null; break;
                case "unsigned": descriptor.SigningCredentials = null; break;
                case "signature":
                    descriptor.SigningCredentials = new SigningCredentials(
                        new RsaSecurityKey(otherRsa) { KeyId = "test-key" }, SecurityAlgorithms.RsaSha256);
                    break;
                case "algorithm":
                    descriptor.SigningCredentials = new SigningCredentials(tokens.Key, SecurityAlgorithms.RsaSha512);
                    break;
            }
        }, claims =>
        {
            switch (scenario)
            {
                case "tenant": claims["tid"] = Guid.NewGuid().ToString(); break;
                case "version": claims["ver"] = "1.0"; break;
                case "id-token": claims.Remove("idtyp"); break;
                case "no-object-id": claims.Remove("oid"); break;
                case "numeric-subject": claims["oid"] = 12345; break;
            }
        });
        if (scenario == "malformed") token = "not-a-jwt";
        if (scenario == "empty") token = "";
        await Assert.ThrowsAsync<SecurityTokenValidationException>(
            () => tokens.CreateValidator().ValidateAsync(token, default));
    }

    [Theory]
    [InlineData("nested")]
    [InlineData("namespaced")]
    [InlineData("scope")]
    public async Task SupportsGenericProviderClaimLayouts(string layout)
    {
        using var tokens = new TokenFixture();
        var options = tokens.Options;
        options.Authority = "https://idp.example.com/realms/nats";
        options.Audiences = ["other-api", "nats"];
        options.SubjectClaim = "sub";
        options.RequiredClaims.Clear();
        options.RequireAnyClaim = [];
        (options.RolesClaim, options.RolesClaimSeparator) = layout switch
        {
            "nested" => ("realm_access.roles", null),
            "namespaced" => ("https://example.com/roles", null),
            _ => ("scope", " "),
        };
        var token = tokens.CreateToken(d => d.Audience = "nats", claims =>
        {
            claims.Clear();
            claims["sub"] = "user-1";
            switch (layout)
            {
                case "nested":
                    claims["realm_access"] = new Dictionary<string, object>
                    {
                        ["roles"] = new[] { "Nats.Publisher", "Nats.Publisher", "offline_access" },
                    };
                    break;
                case "namespaced":
                    claims["https://example.com/roles"] = new[] { "Nats.Publisher", "offline_access" };
                    break;
                default:
                    claims["scope"] = "Nats.Publisher  offline_access";
                    break;
            }
        });
        var identity = await tokens.CreateValidator().ValidateAsync(token, default);
        Assert.Equal("user-1", identity.Subject);
        Assert.Equal(["Nats.Publisher", "offline_access"], identity.Roles);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RequiredClaimMatchesArrayMembership(bool member)
    {
        using var tokens = new TokenFixture();
        tokens.Options.RequiredClaims["groups"] = "nats-users";
        var token = tokens.CreateToken(configureClaims: c =>
            c["groups"] = member ? new[] { "staff", "nats-users" } : new[] { "staff" });
        var validation = tokens.CreateValidator().ValidateAsync(token, default);
        if (member)
            await validation;
        else
            await Assert.ThrowsAsync<SecurityTokenValidationException>(() => validation);
    }

    [Theory]
    [InlineData("at+jwt", true)]
    [InlineData("JWT", false)]
    public async Task EnforcesConfiguredTokenType(string type, bool valid)
    {
        using var tokens = new TokenFixture();
        tokens.Options.ValidTokenTypes = ["at+jwt"];
        var validation = tokens.CreateValidator().ValidateAsync(tokens.CreateToken(d => d.TokenType = type), default);
        if (valid)
            await validation;
        else
            await Assert.ThrowsAsync<SecurityTokenValidationException>(() => validation);
    }

    [Fact]
    public async Task RejectsAlgorithmsOutsideTheConfiguredAllowList()
    {
        using var tokens = new TokenFixture();
        tokens.Options.ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256];
        await Assert.ThrowsAsync<SecurityTokenValidationException>(
            () => tokens.CreateValidator().ValidateAsync(tokens.CreateToken(), default));
    }

    [Fact]
    public async Task RefreshesMetadataForUnknownSigningKey()
    {
        using var tokens = new TokenFixture();
        using var oldRsa = RSA.Create(2048);
        var manager = new RotatingConfigurationManager(
            TokenFixture.Configuration(new RsaSecurityKey(oldRsa) { KeyId = "old-key" }),
            TokenFixture.Configuration(tokens.Key));
        await tokens.CreateValidator(manager).ValidateAsync(tokens.CreateToken(), default);
        Assert.True(manager.Refreshed);
    }

    [Fact]
    public async Task SignsRoleUnionWithConnectionKeyAndCappedExpiry()
    {
        using var tokens = new TokenFixture();
        using var key = KeyPair.CreatePair(PrefixByte.Account);
        var options = CreateOptions();
        var authorizer = new NatsAuthorizer(tokens.CreateValidator(), Options.Create(options), key,
            NullLogger<NatsAuthorizer>.Instance);
        using var userKeyPair = KeyPair.CreatePair(PrefixByte.User);
        var userKey = userKeyPair.GetPublicKey();
        var token = tokens.CreateToken(configureClaims: c =>
            c["roles"] = new[] { "Nats.Publisher", "Nats.Subscriber", "Unknown" });
        var before = DateTimeOffset.UtcNow;
        var result = await authorizer.AuthorizeAsync(Request(userKey, token), default);
        Assert.Equal(0, result.ErrorCode);
        var user = NatsJwt.DecodeUserClaims(result.Token);
        Assert.Equal(userKey, user.Subject);
        Assert.Equal(key.GetPublicKey(), user.Issuer);
        Assert.Equal("APP", user.Audience);
        Assert.Equal(["events.>"], user.User.Pub.Allow);
        Assert.Equal(["events.>"], user.User.Sub.Allow);
        Assert.True(user.Expires.HasValue);
        Assert.InRange(user.Expires.Value, before.AddSeconds(299), DateTimeOffset.UtcNow.AddSeconds(300));

        using var serverKeyPair = KeyPair.CreatePair(PrefixByte.Server);
        var server = serverKeyPair.GetPublicKey();
        var response = NatsJwt.NewAuthorizationResponseClaims(userKey);
        response.Audience = server;
        response.AuthorizationResponse.Jwt = result.Token;
        var signedResponse = await authorizer.SignResponseAsync(response, default);
        var decoded = NatsJwt.DecodeClaims<NatsAuthorizationResponseClaims>(signedResponse);
        Assert.Equal(server, decoded.Audience);
        Assert.Equal(userKey, decoded.Subject);
        Assert.Equal(key.GetPublicKey(), decoded.Issuer);
        Assert.Equal(result.Token, decoded.AuthorizationResponse.Jwt);
    }

    [Theory]
    [InlineData("Nats.Publisher", true)]
    [InlineData("Nats.Subscriber", false)]
    public async Task EmptyPermissionDirectionIsExplicitlyDenied(string role, bool publisher)
    {
        using var tokens = new TokenFixture();
        using var signingKey = KeyPair.CreatePair(PrefixByte.Account);
        using var userKey = KeyPair.CreatePair(PrefixByte.User);
        var authorizer = new NatsAuthorizer(tokens.CreateValidator(), Options.Create(CreateOptions()),
            signingKey, NullLogger<NatsAuthorizer>.Instance);
        var expiry = DateTime.UtcNow.AddSeconds(60);
        var token = tokens.CreateToken(d => d.Expires = expiry, c => c["roles"] = new[] { role });
        var result = await authorizer.AuthorizeAsync(
            Request(userKey.GetPublicKey(), token), default);
        var user = NatsJwt.DecodeUserClaims(result.Token);
        Assert.Equal([">"], (publisher ? user.User.Sub : user.User.Pub).Deny);
        Assert.True(user.Expires.HasValue);
        Assert.Equal(new DateTimeOffset(expiry).ToUnixTimeSeconds(), user.Expires.Value.ToUnixTimeSeconds());
    }

    [Theory]
    [InlineData("Unknown")]
    [InlineData("nats.publisher")]
    [InlineData("")]
    public async Task DeniesMissingOrUnmappedRoles(string role)
    {
        using var tokens = new TokenFixture();
        using var signingKey = KeyPair.CreatePair(PrefixByte.Account);
        using var userKey = KeyPair.CreatePair(PrefixByte.User);
        var authorizer = new NatsAuthorizer(tokens.CreateValidator(), Options.Create(CreateOptions()),
            signingKey, NullLogger<NatsAuthorizer>.Instance);
        var result = await authorizer.AuthorizeAsync(
            Request(userKey.GetPublicKey(),
                tokens.CreateToken(configureClaims: c => c["roles"] = new[] { role })), default);
        Assert.Equal(401, result.ErrorCode);
        Assert.Empty(result.Token);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MetadataFailureOrTimeoutDeniesWithoutIssuingCredentials(bool timeout)
    {
        using var tokens = new TokenFixture();
        using var signingKey = KeyPair.CreatePair(PrefixByte.Account);
        using var userKey = KeyPair.CreatePair(PrefixByte.User);
        var manager = new UnavailableConfigurationManager(timeout);
        var options = CreateOptions();
        options.RequestTimeoutSeconds = 1;
        var authorizer = new NatsAuthorizer(tokens.CreateValidator(manager), Options.Create(options),
            signingKey, NullLogger<NatsAuthorizer>.Instance);
        var result = await authorizer.AuthorizeAsync(
            Request(userKey.GetPublicKey(), tokens.CreateToken()), default)
            .AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(401, result.ErrorCode);
        Assert.Empty(result.Token);
    }

    [Fact]
    public async Task CallerCancellationIsNotConvertedToAnAuthenticationDenial()
    {
        using var tokens = new TokenFixture();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            tokens.CreateValidator(new UnavailableConfigurationManager(true))
                .ValidateAsync(tokens.CreateToken(), cancellation.Token));
    }

    internal static CalloutOptions CreateOptions() => new()
    {
        Roles = new()
        {
            ["Nats.Publisher"] = new() { Publish = ["events.>"] },
            ["Nats.Subscriber"] = new() { Subscribe = ["events.>"] },
        },
    };

    private static NatsAuthorizationRequest Request(string key, string token) =>
        new() { UserNKey = key, NatsConnectOptions = new() { Token = token } };

    private sealed class RotatingConfigurationManager(
        OpenIdConnectConfiguration oldConfiguration,
        OpenIdConnectConfiguration newConfiguration) : IConfigurationManager<OpenIdConnectConfiguration>
    {
        public bool Refreshed { get; private set; }
        public void RequestRefresh() => Refreshed = true;
        public Task<OpenIdConnectConfiguration> GetConfigurationAsync(CancellationToken cancellationToken) =>
            Task.FromResult(Refreshed ? newConfiguration : oldConfiguration);
    }

    private sealed class UnavailableConfigurationManager(bool timeout) : IConfigurationManager<OpenIdConnectConfiguration>
    {
        public void RequestRefresh() { }
        public Task<OpenIdConnectConfiguration> GetConfigurationAsync(CancellationToken cancellationToken) =>
            timeout
                ? new TaskCompletionSource<OpenIdConnectConfiguration>().Task
                : Task.FromException<OpenIdConnectConfiguration>(new HttpRequestException("Test metadata outage."));
    }
}

using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NATS.Jwt;
using NATS.Jwt.Models;
using NATS.NKeys;
using Xunit;

namespace EntraAuthCallout.Tests;

public sealed class CalloutProtocolTests : IDisposable
{
    private readonly TokenFixture _tokens = new();
    private readonly KeyPair _signingKey = KeyPair.CreatePair(PrefixByte.Account);
    private readonly KeyPair _encryptionKey = KeyPair.CreatePair(PrefixByte.Curve);
    private readonly KeyPair _serverKey = KeyPair.CreatePair(PrefixByte.Server);
    private readonly KeyPair _serverEncryptionKey = KeyPair.CreatePair(PrefixByte.Curve);
    private readonly KeyPair _userKey = KeyPair.CreatePair(PrefixByte.User);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReturnsSignedEncryptedSuccessOrDenial(bool authorized)
    {
        var claims = CreateRequest(authorized ? _tokens.CreateToken() : "invalid-token");
        var response = await CreateProtocol().ProcessAsync(
            Encrypt(claims), _serverEncryptionKey.GetPublicKey(), default);
        var jwt = Encoding.UTF8.GetString(_serverEncryptionKey.Open(response, _encryptionKey.GetPublicKey()));
        var decoded = NatsJwt.DecodeClaims<NatsAuthorizationResponseClaims>(jwt);
        Assert.Equal(_signingKey.GetPublicKey(), decoded.Issuer);
        Assert.Equal(_userKey.GetPublicKey(), decoded.Subject);
        Assert.Equal(_serverKey.GetPublicKey(), decoded.Audience);
        if (authorized)
        {
            var user = NatsJwt.DecodeUserClaims(decoded.AuthorizationResponse.Jwt);
            Assert.Equal(_userKey.GetPublicKey(), user.Subject);
            Assert.Equal("APP", user.Audience);
        }
        else
        {
            Assert.Equal("Access denied", decoded.AuthorizationResponse.Error);
            Assert.True(string.IsNullOrEmpty(decoded.AuthorizationResponse.Jwt));
        }
    }

    [Theory]
    [InlineData("audience")]
    [InlineData("server")]
    [InlineData("user")]
    [InlineData("xkey")]
    [InlineData("signature")]
    [InlineData("plaintext")]
    [InlineData("ciphertext")]
    [InlineData("empty")]
    [InlineData("header")]
    [InlineData("header-base32")]
    public async Task RejectsInvalidRequests(string scenario)
    {
        var claims = CreateRequest(_tokens.CreateToken());
        switch (scenario)
        {
            case "audience": claims.Audience = "different-audience"; break;
            case "server": claims.AuthorizationRequest.NatsServer.Id = _userKey.GetPublicKey(); break;
            case "user": claims.AuthorizationRequest.UserNKey = _serverKey.GetPublicKey(); break;
            case "xkey": claims.AuthorizationRequest.NatsServer.XKey = _encryptionKey.GetPublicKey(); break;
        }

        var jwt = NatsJwt.EncodeAuthorizationRequestClaims(claims, _serverKey);
        if (scenario == "signature")
        {
            var parts = jwt.Split('.');
            var signature = Convert.FromBase64String(parts[2].Replace('-', '+').Replace('_', '/') + "==");
            signature[0] ^= 1;
            parts[2] = Convert.ToBase64String(signature).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            jwt = string.Join('.', parts);
        }
        var payload = _serverEncryptionKey.Seal(Encoding.UTF8.GetBytes(jwt), _encryptionKey.GetPublicKey());
        if (scenario == "plaintext") payload = Encoding.UTF8.GetBytes(jwt);
        if (scenario == "ciphertext") payload[^1] ^= 1;
        if (scenario == "empty") payload = [];

        var header = scenario switch
        {
            "header" => "invalid-xkey",
            "header-base32" => new string('!', 56),
            _ => _serverEncryptionKey.GetPublicKey(),
        };
        var exception = await Record.ExceptionAsync(() => CreateProtocol().ProcessAsync(
            payload, header, default).AsTask());
        Assert.NotNull(exception);
        Assert.True(exception is NatsJwtException or NKeysException or ArgumentException, exception.ToString());
    }

    private CalloutProtocol CreateProtocol() => new(_encryptionKey,
        new EntraAuthorizer(_tokens.CreateValidator(), Options.Create(AuthenticationTests.CreateOptions()),
            _signingKey, NullLogger<EntraAuthorizer>.Instance));

    private NatsAuthorizationRequestClaims CreateRequest(string token)
    {
        var claims = NatsJwt.NewAuthorizationRequestClaims(_userKey.GetPublicKey());
        claims.Audience = "nats-authorization-request";
        claims.AuthorizationRequest = new()
        {
            UserNKey = _userKey.GetPublicKey(),
            NatsServer = new() { Id = _serverKey.GetPublicKey(), XKey = _serverEncryptionKey.GetPublicKey() },
            NatsConnectOptions = new() { Token = token },
        };
        return claims;
    }

    private byte[] Encrypt(NatsAuthorizationRequestClaims claims) =>
        _serverEncryptionKey.Seal(Encoding.UTF8.GetBytes(
            NatsJwt.EncodeAuthorizationRequestClaims(claims, _serverKey)), _encryptionKey.GetPublicKey());

    public void Dispose()
    {
        _tokens.Dispose();
        _signingKey.Dispose();
        _encryptionKey.Dispose();
        _serverKey.Dispose();
        _serverEncryptionKey.Dispose();
        _userKey.Dispose();
    }
}

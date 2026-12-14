using System.Text;
using NATS.Jwt;
using NATS.Jwt.Models;
using NATS.NKeys;

namespace EntraAuthCallout;

public sealed class CalloutProtocol(KeyPair encryptionKey, EntraAuthorizer authorizer)
{
    public async ValueTask<byte[]> ProcessAsync(
        byte[] data, string serverXKey, CancellationToken cancellationToken)
    {
        if (data.Length < 4 || data.Length > NatsJwt.MaxTokenSize
            || !IsPublicKey(serverXKey, PrefixByte.Curve))
            throw new NatsJwtException("Invalid encrypted callout request.");

        var plaintext = encryptionKey.Open(data, serverXKey);
        var claims = NatsJwt.DecodeClaims<NatsAuthorizationRequestClaims>(Encoding.UTF8.GetString(plaintext));
        var request = claims.AuthorizationRequest;
        if (request is null || request.NatsServer is null || request.NatsConnectOptions is null
            || claims.Audience != "nats-authorization-request"
            || !IsPublicKey(claims.Issuer, PrefixByte.Server)
            || claims.Issuer != request.NatsServer.Id
            || !IsPublicKey(request.UserNKey, PrefixByte.User)
            || request.NatsServer.XKey != serverXKey)
            throw new NatsJwtException("Invalid callout request claims.");

        var result = await authorizer.AuthorizeAsync(request, cancellationToken);
        var response = NatsJwt.NewAuthorizationResponseClaims(request.UserNKey);
        response.Audience = request.NatsServer.Id;
        if (result.ErrorCode != 0)
            response.AuthorizationResponse.Error = result.ErrorMessage;
        else
            response.AuthorizationResponse.Jwt = result.Token;

        var jwt = await authorizer.SignResponseAsync(response, cancellationToken);
        return encryptionKey.Seal(Encoding.UTF8.GetBytes(jwt), serverXKey);
    }

    private static bool IsPublicKey(string? key, PrefixByte prefix) =>
        key is { Length: 56 } && KeyPair.IsValidPublicKey(prefix, key);
}

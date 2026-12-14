namespace NatsOidcCallout;

public sealed class OidcOptions
{
    public static readonly string[] SupportedAlgorithms =
        ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"];

    /// <summary>Issuer URL; discovery is loaded from {Authority}/.well-known/openid-configuration.</summary>
    public string Authority { get; set; } = "";
    public string? MetadataAddress { get; set; }
    public bool RequireHttpsMetadata { get; set; } = true;
    /// <summary>Accepted <c>iss</c> values; defaults to <see cref="Authority"/> exactly as configured.</summary>
    public string[] ValidIssuers { get; set; } = [];
    public string[] Audiences { get; set; } = [];
    /// <summary>Accepted asymmetric signing algorithms; defaults to RS256.</summary>
    public string[] ValidAlgorithms { get; set; } = [];
    /// <summary>Accepted JWT <c>typ</c> header values (e.g. <c>at+jwt</c>); empty disables the check.</summary>
    public string[] ValidTokenTypes { get; set; } = [];
    public string SubjectClaim { get; set; } = "sub";
    /// <summary>Top-level claim name or dot-separated path into nested objects (e.g. <c>realm_access.roles</c>).</summary>
    public string RolesClaim { get; set; } = "roles";
    /// <summary>Splits string role claim values (e.g. <c>" "</c> for an OAuth <c>scope</c> claim).</summary>
    public string? RolesClaimSeparator { get; set; }
    /// <summary>Claims that must equal the configured value (or contain it, for array claims).</summary>
    public Dictionary<string, string> RequiredClaims { get; set; } = new(StringComparer.Ordinal);
    /// <summary>At least one of these claims must be present and non-empty.</summary>
    public string[] RequireAnyClaim { get; set; } = [];
    public int ClockSkewSeconds { get; set; }

    public string EffectiveMetadataAddress => string.IsNullOrWhiteSpace(MetadataAddress)
        ? $"{Authority.TrimEnd('/')}/.well-known/openid-configuration"
        : MetadataAddress;

    public string[] EffectiveIssuers => ValidIssuers.Length > 0 ? ValidIssuers : [Authority];

    public string[] EffectiveAlgorithms => ValidAlgorithms.Length > 0 ? ValidAlgorithms : ["RS256"];
}

public sealed class CalloutOptions
{
    public string Url { get; set; } = "nats://localhost:4222";
    public string Username { get; set; } = "auth-callout";
    public string Password { get; set; } = "";
    public string SigningSeedFile { get; set; } = "";
    public string EncryptionSeedFile { get; set; } = "";
    public string AuthAccount { get; set; } = "AUTH";
    public string TargetAccount { get; set; } = "APP";
    public int MaxSessionSeconds { get; set; } = 300;
    public int RequestTimeoutSeconds { get; set; } = 5;
    public Dictionary<string, RolePermissions> Roles { get; set; } = new(StringComparer.Ordinal);
}

public sealed class RolePermissions
{
    public string[] Publish { get; set; } = [];
    public string[] Subscribe { get; set; } = [];
}

internal static class SubjectPermission
{
    public static bool IsValid(string subject)
    {
        if (string.IsNullOrWhiteSpace(subject) || subject.Any(char.IsWhiteSpace))
            return false;

        var tokens = subject.Split('.');
        return tokens.Select((token, index) => token.Length > 0
            && (!token.Contains('>') || token == ">" && index == tokens.Length - 1)
            && (!token.Contains('*') || token == "*")).All(valid => valid);
    }
}

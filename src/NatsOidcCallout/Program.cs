using NatsOidcCallout;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddOptions<OidcOptions>()
    .BindConfiguration("Oidc")
    .Validate(o => IsAllowedUrl(o.Authority, o.RequireHttpsMetadata)
        && IsAllowedUrl(o.EffectiveMetadataAddress, o.RequireHttpsMetadata),
        "Oidc:Authority (and Oidc:MetadataAddress, if set) must be absolute https:// URLs.")
    .Validate(o => o.Audiences is { Length: > 0 } && o.Audiences.All(a => !string.IsNullOrWhiteSpace(a)),
        "Oidc:Audiences requires at least one audience.")
    .Validate(o => o.ValidIssuers.All(i => !string.IsNullOrWhiteSpace(i)), "Oidc:ValidIssuers contains an empty value.")
    .Validate(o => o.EffectiveAlgorithms.All(OidcOptions.SupportedAlgorithms.Contains),
        $"Oidc:ValidAlgorithms only supports {string.Join(", ", OidcOptions.SupportedAlgorithms)}.")
    .Validate(o => !string.IsNullOrWhiteSpace(o.SubjectClaim) && !string.IsNullOrWhiteSpace(o.RolesClaim),
        "Oidc:SubjectClaim and Oidc:RolesClaim are required.")
    .Validate(o => o.RequiredClaims.All(c => !string.IsNullOrWhiteSpace(c.Key) && c.Value is not null)
        && o.RequireAnyClaim.All(c => !string.IsNullOrWhiteSpace(c))
        && o.ValidTokenTypes.All(t => !string.IsNullOrWhiteSpace(t)),
        "Oidc:RequiredClaims, RequireAnyClaim and ValidTokenTypes must not contain empty values.")
    .Validate(o => o.ClockSkewSeconds is >= 0 and <= 300, "Oidc:ClockSkewSeconds must be between 0 and 300.")
    .ValidateOnStart();
builder.Services.AddOptions<CalloutOptions>()
    .BindConfiguration("Callout")
    .Validate(o => Uri.TryCreate(o.Url, UriKind.Absolute, out var uri)
        && uri.Scheme is "nats" or "tls", "Callout:Url must be a nats:// or tls:// URL.")
    .Validate(o => !string.IsNullOrWhiteSpace(o.Username) && !string.IsNullOrWhiteSpace(o.Password),
        "Callout:Username and Password are required.")
    .Validate(o => !string.IsNullOrWhiteSpace(o.SigningSeedFile)
        && !string.IsNullOrWhiteSpace(o.EncryptionSeedFile), "Both callout seed file paths are required.")
    .Validate(o => !string.IsNullOrWhiteSpace(o.AuthAccount) && !string.IsNullOrWhiteSpace(o.TargetAccount)
        && o.TargetAccount != o.AuthAccount, "TargetAccount must differ from AuthAccount.")
    .Validate(o => o.MaxSessionSeconds is > 0 and <= 86400
        && o.RequestTimeoutSeconds is > 0 and <= 60, "Invalid session or request timeout.")
    .Validate(o => o.Roles is { Count: > 0 } && o.Roles.All(r => !string.IsNullOrWhiteSpace(r.Key)
        && r.Value is not null && r.Value.Publish is not null && r.Value.Subscribe is not null
        && r.Value.Publish.Concat(r.Value.Subscribe).All(SubjectPermission.IsValid)),
        "Configure at least one role, using valid NATS subject permissions.")
    .ValidateOnStart();
builder.Services.AddSingleton<IConfigurationManager<OpenIdConnectConfiguration>>(sp =>
{
    var options = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<OidcOptions>>().Value;
    return new ConfigurationManager<OpenIdConnectConfiguration>(
        options.EffectiveMetadataAddress,
        new OpenIdConnectConfigurationRetriever(),
        new HttpDocumentRetriever { RequireHttps = options.RequireHttpsMetadata });
});
builder.Services.AddSingleton<OidcTokenValidator>();
builder.Services.AddHostedService<CalloutWorker>();
await builder.Build().RunAsync();

static bool IsAllowedUrl(string value, bool requireHttps) =>
    Uri.TryCreate(value, UriKind.Absolute, out var uri)
    && (uri.Scheme == Uri.UriSchemeHttps || !requireHttps && uri.Scheme == Uri.UriSchemeHttp);

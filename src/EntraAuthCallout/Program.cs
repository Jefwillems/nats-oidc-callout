using EntraAuthCallout;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddOptions<EntraOptions>()
    .BindConfiguration("Entra")
    .PostConfigure(o => o.TenantId = o.TenantId.ToLowerInvariant())
    .Validate(o => Guid.TryParseExact(o.TenantId, "D", out var id) && id != Guid.Empty,
        "Entra:TenantId must be a non-empty tenant GUID.")
    .Validate(o => !string.IsNullOrWhiteSpace(o.Audience), "Entra:Audience is required.")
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
    var options = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<EntraOptions>>().Value;
    return new ConfigurationManager<OpenIdConnectConfiguration>(
        $"{options.Issuer}/.well-known/openid-configuration",
        new OpenIdConnectConfigurationRetriever(),
        new HttpDocumentRetriever { RequireHttps = true });
});
builder.Services.AddSingleton<EntraTokenValidator>();
builder.Services.AddHostedService<CalloutWorker>();
await builder.Build().RunAsync();

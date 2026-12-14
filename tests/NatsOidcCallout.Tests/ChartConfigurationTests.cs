using Microsoft.Extensions.Configuration;
using Xunit;

namespace NatsOidcCallout.Tests;

public sealed class ChartConfigurationTests
{
    [Fact]
    public void EnvironmentSettingsMergeWithImageConfigurationWithoutExampleRoles()
    {
        var prefix = $"CHART_TEST_{Guid.NewGuid():N}_";
        var settings = new Dictionary<string, string>
        {
            ["Oidc__Authority"] = "https://issuer.example.com",
            ["Oidc__Audiences__0"] = "nats-api",
            ["Oidc__RequiredClaims__tier"] = "premium",
            ["Callout__Roles__Nats.Publisher__Publish__0"] = "events.>",
        };
        try
        {
            foreach (var (key, value) in settings)
                Environment.SetEnvironmentVariable(prefix + key, value);

            var configuration = new ConfigurationBuilder()
                .AddJsonFile(Path.Combine(AppContext.BaseDirectory, "appsettings.json"))
                .AddEnvironmentVariables(prefix)
                .Build();
            var oidc = configuration.GetSection("Oidc").Get<OidcOptions>()!;
            var callout = configuration.GetSection("Callout").Get<CalloutOptions>()!;

            Assert.Equal("https://issuer.example.com", oidc.Authority);
            Assert.Equal(["nats-api"], oidc.Audiences);
            Assert.Equal("premium", oidc.RequiredClaims["tier"]);
            Assert.Single(callout.Roles);
            Assert.Equal(["events.>"], callout.Roles["Nats.Publisher"].Publish);
            Assert.Empty(callout.Roles["Nats.Publisher"].Subscribe);
            Assert.Equal("Information", configuration["Logging:LogLevel:Default"]);
        }
        finally
        {
            foreach (var key in settings.Keys)
                Environment.SetEnvironmentVariable(prefix + key, null);
        }
    }
}

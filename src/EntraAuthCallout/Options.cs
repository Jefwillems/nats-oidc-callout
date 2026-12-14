namespace EntraAuthCallout;

public sealed class EntraOptions
{
    public string TenantId { get; set; } = "";
    public string Audience { get; set; } = "";
    public string Issuer => $"https://login.microsoftonline.com/{TenantId}/v2.0";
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

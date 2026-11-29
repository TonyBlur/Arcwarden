var suites = new (string Name, Func<Task> Run)[]
{
    (nameof(SendLifecycleChecks), SendLifecycleChecks.RunAsync),
    (nameof(ItemAuthorizationChecks), ItemAuthorizationChecks.RunAsync),
    (nameof(OrganizationChecks), OrganizationChecks.RunAsync),
    (nameof(OwnershipChecks), OwnershipChecks.RunAsync),
    Synchronous(nameof(SshKeyChecks), SshKeyChecks.Run),
    (nameof(SshAgentChecks), SshAgentChecks.RunAsync),
    (nameof(SshAgentBindingChecks), SshAgentBindingChecks.RunAsync),
    (nameof(DeviceLoginChecks), DeviceLoginChecks.RunAsync),
    Synchronous(nameof(AccountFingerprintChecks), AccountFingerprintChecks.Run),
    Synchronous(nameof(TotpCompatibilityChecks), TotpCompatibilityChecks.Run),
    (nameof(AttachmentChecks), AttachmentChecks.RunAsync),
    Synchronous(nameof(WebAuthnTwoStepChecks), WebAuthnTwoStepChecks.Run),
    (nameof(LoginVerificationChecks), LoginVerificationChecks.RunAsync),
    (nameof(EnterpriseSsoChecks), EnterpriseSsoChecks.RunAsync),
    (nameof(PasskeyLoginChecks), PasskeyLoginChecks.RunAsync),
    (nameof(AccountRegistrationChecks), AccountRegistrationChecks.RunAsync),
    (nameof(DeviceSignInChecks), DeviceSignInChecks.RunAsync),
    (nameof(VaultNotificationChecks), VaultNotificationChecks.RunAsync),
    (nameof(VaultSyncResponseChecks), VaultSyncResponseChecks.RunAsync),
    (nameof(VaultIncrementalSyncChecks), VaultIncrementalSyncChecks.RunAsync),
    (nameof(OfflineCacheChecks), OfflineCacheChecks.RunAsync),
    Synchronous(nameof(SessionTimeoutChecks), SessionTimeoutChecks.Run),
    (nameof(VaultTypeChecks), VaultTypeChecks.RunAsync),
    (nameof(ProtonPassImportChecks), ProtonPassImportChecks.RunAsync),
    (nameof(OnePasswordImportChecks), OnePasswordImportChecks.RunAsync),
    (nameof(DashlaneImportChecks), DashlaneImportChecks.RunAsync),
    (nameof(EnpassImportChecks), EnpassImportChecks.RunAsync),
    (nameof(RoboFormImportChecks), RoboFormImportChecks.RunAsync),
    (nameof(KeeperImportChecks), KeeperImportChecks.RunAsync),
    (nameof(PasswordSafeImportChecks), PasswordSafeImportChecks.RunAsync),
    (nameof(VendorCsvImportChecks), VendorCsvImportChecks.RunAsync),
    (nameof(KeePassImportChecks), KeePassImportChecks.RunAsync),
    Synchronous(nameof(UnlockSyncChecks), UnlockSyncChecks.Run),
    Synchronous(nameof(VaultFolderHierarchyChecks), VaultFolderHierarchyChecks.Run),
    Synchronous(nameof(VaultSharedFolderPinChecks), VaultSharedFolderPinChecks.Run),
    Synchronous(nameof(VaultListFilterChecks), VaultListFilterChecks.Run),
    (nameof(VaultSearchChecks), VaultSearchChecks.RunAsync),
    (nameof(VaultCreationChecks), VaultCreationChecks.RunAsync),
    (nameof(BrowserUnlockChecks), BrowserUnlockChecks.RunAsync),
    (nameof(BrowserSdkChecks), BrowserSdkChecks.RunAsync),
    (nameof(VaultCoseChecks), VaultCoseChecks.RunAsync),
    Synchronous(nameof(V2AccountStateChecks), V2AccountStateChecks.Run),
    (nameof(VaultBlobChecks), VaultBlobChecks.RunAsync),
    (nameof(V2SignInChecks), V2SignInChecks.RunAsync),
    ($"{nameof(V2SignInChecks)}.VerifyLegacyItemSendsAsync", V2SignInChecks.VerifyLegacyItemSendsAsync),
    (nameof(AliasGeneratorChecks), AliasGeneratorChecks.RunAsync),
    (nameof(GeneratorOptionsChecks), GeneratorOptionsChecks.RunAsync),
};

if (args is ["--list"])
{
    foreach (var suite in suites) Console.WriteLine(suite.Name);
    return 0;
}

if (args is ["--filter", var filter] && !string.IsNullOrWhiteSpace(filter))
{
    suites = suites.Where(suite => suite.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)).ToArray();
    if (suites.Length == 0)
    {
        Console.Error.WriteLine($"No regression suites match '{filter}'. Use --list to see the available suites.");
        return 2;
    }
}
else if (args.Length != 0)
{
    Console.Error.WriteLine("Usage: Arcwarden.Core.Tests [--list | --filter <suite name substring>]");
    return 2;
}

var failures = 0;
foreach (var suite in suites)
{
    try { await suite.Run(); }
    catch (Exception error)
    {
        failures++;
        Console.Error.WriteLine($"FAIL [{suite.Name}]{Environment.NewLine}{error}");
    }
}

Console.WriteLine($"Regression suites: {suites.Length - failures} passed, {failures} failed, {suites.Length} run.");
return failures == 0 ? 0 : 1;

static (string Name, Func<Task> Run) Synchronous(string name, Action run) => (name, () =>
{
    run();
    return Task.CompletedTask;
});

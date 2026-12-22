## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Verification

- [ ] `dotnet build Arcwarden.slnx --configuration Release -p:Platform=x64` succeeds with 0 warnings
- [ ] `dotnet run --project tests/Arcwarden.Core.Tests --configuration Release --no-build` passes
- [ ] `pwsh -NoProfile -File scripts/Test-Localization.ps1 -RequireCompleteLocale zh-CN` passes
- [ ] UI changes checked in Dark & Light themes and narrow/wide windows (if applicable)
- [ ] Only synthetic test data used (no real credentials, tokens, or personal vault exports)

## Related Issues

<!-- e.g. Fixes #123 -->

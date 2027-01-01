# Third-Party Notices

Arcwarden is licensed under the [MIT License](LICENSE). It incorporates or depends on the following third-party software and data assets. Full license texts for bundled libraries are also included in the [`licenses/`](licenses/) directory.

## Libraries and Runtime Components

| Component | License | Project / Notice |
| --- | --- | --- |
| **Microsoft UI Reactor** | MIT | <https://github.com/microsoft/microsoft-ui-reactor> |
| **Windows App SDK** (`WinUI`, `Runtime`, `DWrite`, `Foundation`, `InteractiveExperiences`, `Base`) | MIT / Microsoft Software License Terms | <https://github.com/microsoft/WindowsAppSDK> |
| **Microsoft Edge WebView2** | Microsoft Software License Terms | <https://developer.microsoft.com/microsoft-edge/webview2/> |
| **ASP.NET Core SignalR Client** | MIT | <https://github.com/dotnet/aspnetcore> |
| **System.Formats.Cbor** | MIT | <https://github.com/dotnet/runtime> |
| **BouncyCastle.Cryptography** | MIT | <https://www.bouncycastle.org/csharp/> ([licenses/BouncyCastle.Cryptography.md](licenses/BouncyCastle.Cryptography.md)) |
| **SSH.NET** | MIT | <https://github.com/sshnet/SSH.NET> ([licenses/SSH.NET.txt](licenses/SSH.NET.txt)) |
| **zxcvbn-core** | MIT | <https://github.com/trichards57/zxcvbn-cs> ([licenses/zxcvbn-core.txt](licenses/zxcvbn-core.txt)) |

## Bundled Data Assets

### EFF Large Wordlist (`src/Arcwarden/Assets/EffWords.txt`)
- **Author:** Electronic Frontier Foundation (EFF)
- **Source:** <https://www.eff.org/dice> (`eff_large_wordlist.txt`)
- **License:** Creative Commons Attribution 4.0 International (**CC BY 4.0**), <https://creativecommons.org/licenses/by/4.0/>
- **Changes:** Bundled unmodified as the local passphrase generation word list.

### Microsoft Fluent UI System Icons (`src/Arcwarden/Assets/Fonts/FluentSystemIcons-Regular.ttf`)
- **Author:** Microsoft Corporation
- **Source:** <https://github.com/microsoft/fluentui-system-icons> (`fonts/FluentSystemIcons-Regular.ttf`)
- **License:** MIT License ([licenses/fluentui-system-icons.txt](licenses/fluentui-system-icons.txt))
- **Changes:** Subsetted via `scripts/Build-FluentIconsFont.py` to retain only the icons used by Arcwarden.

## Trademarks & Independence

Bitwarden is a registered trademark of Bitwarden Inc. Vaultwarden is an independent community project. Arcwarden is an independent third-party Windows client and is not affiliated with, endorsed by, or sponsored by Bitwarden Inc.

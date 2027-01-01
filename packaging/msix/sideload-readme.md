# Arcwarden MSIX from GitHub

Extract the ZIP and open Windows PowerShell in the extracted directory. Run the installer using a process-only execution policy for this window.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1
```

The installer checks the package identity and its embedded signer, then displays the signing certificate fingerprint. The first install asks for administrator approval to trust the public certificate in Local Machine → Trusted People. Windows installs the package for the user who ran the installer. During upgrades or same-version reinstalls, `Install.ps1` automatically prompts to close running Arcwarden instances and preserves your local application data (`LocalState`). To remove the app, its local data, and browser registrations, run `Uninstall.ps1` from Windows PowerShell. After removing all Arcwarden GitHub builds, you can remove the certificate identified by that fingerprint from Trusted People.

## 简体中文

解压 ZIP，在解压后的目录打开 Windows PowerShell，再运行上面的安装命令。首次安装会要求管理员确认，将公开证书添加到「本地计算机 → 受信任的人」。升级或同版本覆盖安装时，`Install.ps1` 会自动提示关闭正在运行的 Arcwarden 并安全保留本地应用数据（`LocalState`）。完整卸载可运行 `Uninstall.ps1`。所有 GitHub 版均已卸载后，可按指纹移除该证书。

# TermsrvPatcher

[![License: MIT](https://img.shields.io/github/license/fabianosrc/TermsrvPatcher)](LICENSE)

TermsrvPatcher is a PowerShell script that modifies the local Windows Remote
Desktop Services binary (`termsrv.dll`) to allow concurrent RDP sessions.

> **Maintenance status — legacy.** [RDPControl](https://github.com/fabianosrc/RDPControl)
> is the successor to TermsrvPatcher. Compatibility fixes for this repository
> are considered when there is enough information to investigate them. Support
> for every Windows cumulative update is not guaranteed.

## Compatibility

The script has detection rules for the following Windows releases:

| Windows family | Releases recognized by the script |
| --- | --- |
| Windows 7 | Pro SP1 (64-bit) |
| Windows 10 | Windows 10 client builds |
| Windows 11 | 22H2, 23H2, 24H2, 25H2, and 26H2, subject to build-specific rules |
| Windows Server | 2016, 2019, 2022 (including build 25398), and 2025 |

**This is not a list of verified builds.** Windows cumulative updates can
change `termsrv.dll` without changing the Windows release label. Two DLLs
can even have the same product version and different SHA-256 hashes, as
reported in [#34](https://github.com/fabianosrc/TermsrvPatcher/issues/34).

A recognized Windows release does not guarantee a matching DLL pattern.
A matching pattern, in turn, does not confirm that concurrent RDP sessions
work on that build.

### Windows 11 24H2 on build 26100

The detection logic now recognizes `24H2` on build `26100` instead of
rejecting it as unsupported. Pester tests cover that classification, but
end-to-end behavior on the builds reported in
[#35](https://github.com/fabianosrc/TermsrvPatcher/issues/35) and
[#36](https://github.com/fabianosrc/TermsrvPatcher/issues/36) still needs
confirmation.

## Requirements

- Windows PowerShell 5.1 or later
- Local administrator privileges
- Local console access or another way to reach the machine if RDP is interrupted

## Run the script

Download [TermsrvPatcher.ps1](TermsrvPatcher.ps1), open PowerShell in the
folder where you saved it, and run:

```powershell
.\TermsrvPatcher.ps1
```

The script stops and restarts Remote Desktop Services. Run it from a local
console or make sure you have another way to access the machine. Active RDP
sessions can be interrupted.

## Optional scheduled task

The repository includes [TermsrvPatcherScheduledTask.xml](TermsrvPatcherScheduledTask.xml)
for running the script at startup. It does not guarantee compatibility with
future Windows updates.

1. Open **Task Scheduler**.
2. Select **Action → Import Task** and choose the XML file.
3. Review the task's action before saving. The default script path is
   `C:\TermsrvPatcher.ps1`. If you use a different path, update the action
   arguments.

> **Security note.** The task runs as `SYSTEM` with `HighestAvailable` and
> uses `-ExecutionPolicy Bypass`. Anyone who can replace the script can run
> code as `SYSTEM`. Store it in a directory where only trusted administrators
> can modify or replace it. Do not use Downloads, AppData, or another
> user-writable location.

## Report a compatibility problem

Search the [existing issues](https://github.com/fabianosrc/TermsrvPatcher/issues)
before opening a new one. If an existing issue describes the same problem
on the same build, add your details there.

- **`was not a supported value`** means the script did not recognize the
  release and build combination.
- **`The pattern was not found`** means the selected pattern did not match
  the DLL.
- **The pattern matched, but concurrent sessions still do not work** is a
  separate result. Include what happened when the second session connected.

Run the following read-only diagnostic in PowerShell. It does not execute
the patcher, stop services, or modify the DLL.

```powershell
$os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$dll = Get-Item -LiteralPath "$env:SystemRoot\System32\termsrv.dll"

[pscustomobject]@{
    Edition           = $os.EditionID
    DisplayVersion    = $os.DisplayVersion
    FullOSBuild       = "$($os.CurrentBuild).$($os.UBR)"
    DllProductVersion = $dll.VersionInfo.ProductVersion
    DllSHA256         = (Get-FileHash -LiteralPath $dll.FullName -Algorithm SHA256).Hash
}
```

Paste the text output in the issue. Also include the exact error message,
the commit you tested (or the date you downloaded the script), and whether
the problem started after a Windows update. Do not upload the DLL itself.

## Run the tests

With Pester 5 installed, run the unit tests from the repository root:

```powershell
Invoke-Pester -Path .\tests\Unit -Output Detailed
```

The tests load only `Get-Windows11PatternFamily` from `TermsrvPatcher.ps1`.
They cover the Windows 11 classification rules, including the `25999`/`26000`
boundary and the `24H2` regression on build `26100`. They do not run the
patcher, require administrator privileges, or verify live RDP connections.

## Credits

Based on René Nyffenegger's [patch-termsrv.dll](https://github.com/ReneNyffenegger/patch-termsrv.dll)
project.

## License

[MIT](LICENSE)
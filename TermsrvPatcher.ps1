#Requires -Version 5.1

<#PSScriptInfo

.VERSION 1.1

.GUID 41543292-9400-41d5-8bb8-5fe43f167a03

.AUTHOR Fabiano Silva

.COPYRIGHT Copyright (c) Fabiano Silva

.TAGS Windows PowerShell Multiple RDP

.PROJECTURI https://github.com/fabianosrc/TermsrvPatcher

#>

<#
.SYNOPSIS
    Patch termsrv.dll so that multiple remote users can open an RDP session on a non-Windows Server computer
.DESCRIPTION
    This script patches the termsrv.dll file to allow multiple simultaneous sessions via
    Remote Desktop Connection (RDP) on non-Windows Server computers
.LINK
    http://woshub.com/how-to-allow-multiple-rdp-sessions-in-windows-10
    https://www.mysysadmintips.com/windows/clients/545-multiple-rdp-remote-desktop-sessions-in-windows-10
#>

# Self-elevate the script so with a UAC prompt since this script needs to be run as an Administrator in order to function properly
if (-Not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]'Administrator')) {
    switch ((Get-Culture).Name) {
        'pt-BR' { Write-Host 'Você não executou este script como Administrador. Este script será executado automaticamente como Administrador.' -ForegroundColor Green }
        Default { Write-Host 'You didn''t run this script as an Administrator. This script will self elevate to run as an Administrator and continue.' -ForegroundColor Green }
    }

    Start-Sleep -Milliseconds 2500
    Start-Process PowerShell.exe -ArgumentList ("-NoProfile -ExecutionPolicy Bypass -File `"{0}`"" -f $PSCommandPath) -Verb RunAs
    Exit
}

$OSArchitecture = (Get-CimInstance -ClassName Win32_OperatingSystem).OSArchitecture

$termsrvDllFile = "$env:SystemRoot\System32\termsrv.dll"
$termsrvDllCopy = "$env:SystemRoot\System32\termsrv.dll.copy"
$termsrvPatched = "$env:SystemRoot\System32\termsrv.dll.patched"

$patterns = @{
    Pattern = [regex]'39 81 3C 06 00 00 0F (?:[0-9A-F]{2} ){4}00'
    Win24H2 = [regex]'8B 81 38 06 00 00 39 81 3C 06 00 00 75'
    Win25H2 = [regex]'44 8B 87 3C 06 00 00 44 8B 8F 38 06 00 00 45 3B C1 75 14'
}

function Get-OSInfo {
    $OSInfo = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

    [PSCustomObject]@{
        CurrentBuild = $OSInfo.CurrentBuild
        BuildRevision = $OSInfo.UBR
        FullOSBuild = "$($OSInfo.CurrentBuild).$($OSInfo.UBR)"
        DisplayVersion = $OSInfo.DisplayVersion
        InstallationType = $OSInfo.InstallationType
    }
}

function Get-OSVersion {
    [version]$OSVersion = [System.Environment]::OSVersion.Version
    $installationType = (Get-OSInfo).InstallationType

    if ($installationType -eq 'Client') {
        if ($OSVersion.Major -eq 6 -and $OSVersion.Minor -eq 1) {
            return 'Windows 7'
        } elseif ($OSVersion.Major -eq 10 -and $OSVersion.Build -lt 22000) {
            return 'Windows 10'
        } elseif ($OSVersion.Major -eq 10 -and $OSVersion.Build -ge 22000) {
            return 'Windows 11'
        } else {
            return 'Unsupported OS'
        }
    } elseif ($installationType -eq 'Server') {
        # Use explicit build numbers instead of ranges — Server 2022 (20348) is < 22000,
        # so a -lt 22000 range check would incorrectly match it as Server 2016.
        if ($OSVersion.Major -eq 10 -and $OSVersion.Build -eq 14393) {
            return 'Windows Server 2016'
        } elseif ($OSVersion.Major -eq 10 -and $OSVersion.Build -eq 17763) {
            return 'Windows Server 2019'
        } elseif ($OSVersion.Major -eq 10 -and ($OSVersion.Build -eq 20348 -or $OSVersion.Build -eq 25398)) {
            # 20348 = Server 2022; 25398 = Server 2022 Datacenter Azure Edition (HCI)
            return 'Windows Server 2022'
        } elseif ($OSVersion.Major -eq 10 -and $OSVersion.Build -ge 26100) {
            return 'Windows Server 2025'
        } else {
            return 'Unsupported OS'
        }
    } else {
        return 'Unsupported OS'
    }
}

function Get-Windows11PatternFamily {
    [CmdletBinding()]
    param (
        [Parameter()]
        [string]$DisplayVersion,

        [Parameter()]
        [int]$CurrentBuild
    )

    if ($DisplayVersion -in '22H2', '23H2') {
        return 'Pattern'
    }

    if ($CurrentBuild -lt 26000 -and $DisplayVersion -in '24H2', '25H2') {
        return 'Win24H2'
    }

    if ($CurrentBuild -ge 26000 -and $DisplayVersion -in '24H2', '25H2', '26H2') {
        return 'Win25H2'
    }

    return 'Unsupported'
}

# Retry Copy-Item up to 30 times with a 2-second delay to handle the window where dependent
# services have stopped but still hold a file lock on termsrv.dll.
function Copy-DllWithRetry {
    param(
        [string]$Source,
        [string]$Destination
    )
    for ($i = 1; $i -le 30; $i++) {
        try {
            Copy-Item -Path $Source -Destination $Destination -Force -ErrorAction Stop
            return $true
        } catch {
            Write-Host "Waiting for DLL lock to release (attempt $i/30)..." -ForegroundColor Yellow
            Start-Sleep -Milliseconds 2000
        }
    }
    return $false
}

function Stop-TermService {
    # Stop dependent services first; they can hold termsrv.dll open even after TermService stops.
    Stop-Service -Name UmRdpService, SessionEnv -Force -ErrorAction SilentlyContinue

    try {
        Stop-Service -Name TermService -Force -ErrorAction Stop
    } catch {
        Write-Warning -Message $_.Exception.Message
        exit 1  # exit the script, not just this function
    }

    while ((Get-Service -Name TermService).Status -ne 'Stopped') {
        Start-Sleep -Milliseconds 500
    }

    Write-Host "`nThe Remote Desktop Services (TermService) has been stopped successfully`n" -ForegroundColor Green
}

function Update-Dll {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [regex]$InputPattern,

        [Parameter(Mandatory)]
        [string]$Replacement,

        [Parameter(Mandatory)]
        [string]$TermsrvDllAsText,

        [Parameter(Mandatory)]
        [string]$TermsrvDllAsFile,

        [Parameter(Mandatory)]
        [string]$TermsrvDllAsPatch,

        [Parameter(Mandatory)]
        [System.Security.AccessControl.FileSecurity]$TermsrvAclObject
    )

    begin {
        $match = $TermsrvDllAsText -match $InputPattern
        # Use .Contains() for a literal string check — $Replacement is not a regex pattern.
        $patch = $TermsrvDllAsText.Contains($Replacement)
    }

    process {
        if ($match) {
            Write-Host "`nPattern matching!`n" -ForegroundColor Green

            # Replace only the first occurrence to avoid corrupting the DLL if the
            # byte sequence appears more than once.
            $dllAsTextReplaced = $InputPattern.Replace($TermsrvDllAsText, $Replacement, 1)

            # Use the replaced string to create a byte array again.
            [byte[]] $dllAsBytesReplaced = -split $dllAsTextReplaced -replace '^', '0x'

            # Create termsrv.dll.patched from the byte array.
            [System.IO.File]::WriteAllBytes($TermsrvDllAsPatch, $dllAsBytesReplaced)

            fc.exe /b $TermsrvDllAsPatch $TermsrvDllAsFile
            <#
            .DESCRIPTION
                Compare patched and original DLL (/b: binary comparison) and displays the differences between them.
            .NOTES
                Expected output something like:

                00098BA2: B8 8B
                00098BA3: 00 99
                00098BA4: 01 30
                00098BA5: 00 03
                00098BA7: 89 00
                00098BA8: 81 8B
                00098BA9: 38 B1
                00098BAA: 06 34
                00098BAB: 00 03
                00098BAD: 90 00
            #>

            Start-Sleep -Milliseconds 1500

            if (-not (Copy-DllWithRetry -Source $TermsrvDllAsPatch -Destination $TermsrvDllAsFile)) {
                Write-Warning 'Could not replace termsrv.dll after 30 attempts. Try rebooting and running the script again.'
                Set-Acl -Path $TermsrvDllAsFile -AclObject $TermsrvAclObject
                Start-Service TermService -PassThru
                exit 1
            }
        } elseif ($patch) {
            Write-Host "The file is already patched. No changes are needed.`n" -ForegroundColor Green
        } else {
            Write-Host "The pattern was not found. Nothing will be changed.`n" -ForegroundColor Yellow
        }

        # Restore original Access Control List (ACL):
        Set-Acl -Path $TermsrvDllAsFile -AclObject $TermsrvAclObject

        # Start services again...
        Start-Service TermService -PassThru
    }
}

Stop-TermService

# Save Access Control List (ACL) of termsrv.dll file.
$termsrvDllAcl = Get-Acl -Path $termsrvDllFile

Write-Host "Owner of termsrv.dll: $($termsrvDllAcl.Owner)"

# Only create a backup when one does not already exist. Always overwriting risks replacing a
# clean original backup with a patched copy on subsequent runs.
if (-not (Test-Path $termsrvDllCopy)) {
    Copy-Item -Path $termsrvDllFile -Destination $termsrvDllCopy -Force
    Write-Host "Backup created at $termsrvDllCopy" -ForegroundColor Cyan
} else {
    Write-Host "Backup already exists at $termsrvDllCopy, skipping." -ForegroundColor Cyan
}

# Take ownership of the DLL...
takeown.exe /F $termsrvDllFile
if ($LASTEXITCODE -ne 0) {
    Write-Warning "takeown failed (exit code $LASTEXITCODE). Cannot proceed."
    Set-Acl -Path $termsrvDllFile -AclObject $termsrvDllAcl
    Start-Service TermService -PassThru
    exit 1
}

# Get Current logged in user (changed by .NET class, because in remote connection WMI Object cannot retrieve the user)
$currentUserName = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

# Grant full control to the currently logged in user.
icacls.exe $termsrvDllFile /grant "$($currentUserName):F"
if ($LASTEXITCODE -ne 0) {
    Write-Warning "icacls failed (exit code $LASTEXITCODE). Cannot proceed."
    Set-Acl -Path $termsrvDllFile -AclObject $termsrvDllAcl
    Start-Service TermService -PassThru
    exit 1
}

# Read termsrv.dll as byte array to modify bytes
$dllAsByte = [System.IO.File]::ReadAllBytes($termsrvDllFile)

# Convert the byte array to a string that represents each byte value as a hexadecimal value, separated by spaces
$dllAsText = ($dllAsByte | ForEach-Object { $_.ToString('X2') }) -join ' '

$commonParams = @{
    TermsrvDllAsText = $dllAsText
    TermsrvDllAsFile = $termsrvDllFile
    TermsrvDllAsPatch = $termsrvPatched
    TermsrvAclObject = $termsrvDllAcl
}

switch (Get-OSVersion) {
    'Windows 7' {
        if ($OSArchitecture -eq '64-bit') {
            $win7Replacement = 'B8 00 01 00 00 90 89 87 38 06 00 00 90 90 90 90 90 90'

            if ($dllAsText.Contains($win7Replacement)) {
                Write-Host "The file is already patched. No changes are needed.`n" -ForegroundColor Green
            } else {
                $win7P2 = [regex]'4C 24 60 BB 01 00 00 00'
                $win7P3_18 = [regex]'83 7C 24 50 00 74 18 48 8D'
                $win7P3_43 = [regex]'83 7C 24 50 00 74 43 48 8D'

                switch ((Get-OSInfo).FullOSBuild) {
                    '7601.23964' {
                        $p1 = [regex]'8B 87 38 06 00 00 39 87 3C 06 00 00 0F 84 2F C3 00 00'
                        $dllAsTextReplaced = $p1.Replace($dllAsText, $win7Replacement, 1)
                        $dllAsTextReplaced = $win7P2.Replace($dllAsTextReplaced, '4C 24 60 BB 00 00 00 00', 1)
                        $dllAsTextReplaced = $win7P3_18.Replace($dllAsTextReplaced, '83 7C 24 50 00 EB 18 48 8D', 1)
                    }
                    '7601.24546' {
                        $p1 = [regex]'8B 87 38 06 00 00 39 87 3C 06 00 00 0F 84 3E C4 00 00'
                        $dllAsTextReplaced = $p1.Replace($dllAsText, $win7Replacement, 1)
                        $dllAsTextReplaced = $win7P2.Replace($dllAsTextReplaced, '4C 24 60 BB 00 00 00 00', 1)
                        $dllAsTextReplaced = $win7P3_43.Replace($dllAsTextReplaced, '83 7C 24 50 00 EB 18 48 8D', 1)
                    }
                    Default {
                        $p1 = [regex]'8B 87 38 06 00 00 39 87 3C 06 00 00 0F 84 3E C4 00 00'
                        $dllAsTextReplaced = $p1.Replace($dllAsText, $win7Replacement, 1)
                        $dllAsTextReplaced = $win7P2.Replace($dllAsTextReplaced, '4C 24 60 BB 00 00 00 00', 1)
                        $dllAsTextReplaced = $win7P3_43.Replace($dllAsTextReplaced, '83 7C 24 50 00 EB 18 48 8D', 1)
                    }
                }

                if ($dllAsTextReplaced -eq $dllAsText) {
                    Write-Host "The pattern was not found. Nothing will be changed.`n" -ForegroundColor Yellow
                } else {
                    # Use the replaced string to create a byte array again.
                    [byte[]] $dllAsBytesReplaced = -split $dllAsTextReplaced -replace '^', '0x'

                    # Create termsrv.dll.patched from the byte array.
                    [System.IO.File]::WriteAllBytes($termsrvPatched, $dllAsBytesReplaced)

                    fc.exe /B $termsrvPatched $termsrvDllFile
                    <#
                    .DESCRIPTION
                        Compares termsrv.dll with termsrv.dll.patched and displays the differences between them.
                    .NOTES
                        Expected output something like:

                        00098BA2: B8 8B
                        00098BA3: 00 99
                        00098BA4: 01 30
                        00098BA5: 00 03
                        00098BA7: 89 00
                        00098BA8: 81 8B
                        00098BA9: 38 B1
                        00098BAA: 06 34
                        00098BAB: 00 03
                        00098BAD: 90 00
                    #>

                    Start-Sleep -Milliseconds 1500

                    if (-not (Copy-DllWithRetry -Source $termsrvPatched -Destination $termsrvDllFile)) {
                        Write-Warning 'Could not replace termsrv.dll after 30 attempts. Try rebooting and running the script again.'
                    }
                }
            }
        }

        # Restore original Access Control List (ACL):
        Set-Acl -Path $termsrvDllFile -AclObject $termsrvDllAcl

        Start-Sleep -Milliseconds 2500

        # Start services again...
        Start-Service TermService -PassThru
    }
    'Windows 10' {
        Update-Dll @commonParams -InputPattern $patterns.Pattern -Replacement 'B8 00 01 00 00 89 81 38 06 00 00 90'
    }
    'Windows 11' {
        $osInfo = Get-OSInfo

        switch (Get-Windows11PatternFamily -DisplayVersion $osInfo.DisplayVersion -CurrentBuild $osInfo.CurrentBuild) {
            'Pattern' {
                Update-Dll @commonParams -InputPattern $patterns.Pattern -Replacement 'B8 00 01 00 00 89 81 38 06 00 00 90'
            }
            'Win24H2' {
                Update-Dll @commonParams -InputPattern $patterns.Win24H2 -Replacement 'B8 00 01 00 00 89 81 38 06 00 00 90 EB'
            }
            'Win25H2' {
                Update-Dll @commonParams -InputPattern $patterns.Win25H2 -Replacement '41 B9 00 01 00 00 90 44 89 8F 38 06 00 00 90 90 90 EB 14'
            }
            default {
                Write-Host "Win11 release [$($osInfo.DisplayVersion)] on build [$($osInfo.CurrentBuild)] is not supported." -ForegroundColor Yellow
                Set-Acl -Path $termsrvDllFile -AclObject $termsrvDllAcl
                Start-Service TermService -PassThru
            }
        }
    }
    'Windows Server 2016' {
        Update-Dll @commonParams -InputPattern $patterns.Pattern -Replacement 'B8 00 01 00 00 89 81 38 06 00 00 90'
    }
    'Windows Server 2019' {
        Update-Dll @commonParams -InputPattern $patterns.Pattern -Replacement 'B8 00 01 00 00 89 81 38 06 00 00 90'
    }
    'Windows Server 2022' {
        Update-Dll @commonParams -InputPattern $patterns.Pattern -Replacement 'B8 00 01 00 00 89 81 38 06 00 00 90'
    }
    'Windows Server 2025' {
        Update-Dll @commonParams -InputPattern $patterns.Pattern -Replacement 'B8 00 01 00 00 89 81 38 06 00 00 90'
    }
    'Unsupported OS' {
        Write-Host 'Unable to get OS Version' -ForegroundColor Red
        Set-Acl -Path $termsrvDllFile -AclObject $termsrvDllAcl
        Start-Service TermService -PassThru
    }
}

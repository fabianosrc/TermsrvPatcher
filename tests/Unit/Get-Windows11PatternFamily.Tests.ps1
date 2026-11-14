#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

<#
.SYNOPSIS
Unit tests for Get-Windows11PatternFamily.

.DESCRIPTION
Covers all classification branches of Get-Windows11PatternFamily, the
function responsible for mapping a Windows 11 DisplayVersion and CurrentBuild
pair to the correct byte-pattern family used when patching termsrv.dll.

The function is loaded in isolation via AST extraction so that the top-level
code in TermsrvPatcher.ps1 (which stops services and modifies system files)
is never executed during testing.

Coverage includes:
  - Legacy releases (22H2, 23H2) always map to the classic Pattern family.
  - 24H2 and 25H2 on builds below 26000 map to Win24H2.
  - 24H2, 25H2 and 26H2 on builds 26000 or above map to Win25H2.
  - 26H2 on builds below 26000 is Unsupported (not listed for the Win24H2 branch).
  - Unknown or future releases with no matching rule return Unsupported.
  - Build 26100 with 24H2 selects Win25H2, not Win24H2 (regression for #35 and #36).
  - Boundary value 26000 is the inclusive lower limit for the Win25H2 branch.
#>

BeforeAll {
    
    $scriptRoot = (Get-Item -LiteralPath $PSScriptRoot).Parent.Parent.FullName

    $scriptPath = Join-Path -Path $scriptRoot -ChildPath 'TermsrvPatcher.ps1'

    # $scriptPath  = Join-Path (Split-Path -Parent $PSScriptRoot) 'TermsrvPatcher.ps1'
    $tokens      = $null
    $parseErrors = $null

    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $scriptPath, [ref]$tokens, [ref]$parseErrors
    )

    if ($parseErrors.Count -gt 0) {
        throw ($parseErrors -join [Environment]::NewLine)
    }

    $definition = $ast.Find(
        {
            param ($node)

            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Get-Windows11PatternFamily'
        },
        $false
    )

    if (-not $definition) {
        throw 'Get-Windows11PatternFamily was not found in TermsrvPatcher.ps1.'
    }

    . ([scriptblock]::Create($definition.Extent.Text))

    if (-not (Get-Command -Name 'Get-Windows11PatternFamily' -ErrorAction SilentlyContinue)) {
        throw 'Get-Windows11PatternFamily was parsed but failed to load into the session.'
    }
}

Describe 'Get-Windows11PatternFamily' {

    Context 'Given legacy releases that predate the Win24H2 pattern' {
        It 'Classifies <Release> as Pattern regardless of build number' -ForEach @(
            @{ Release = '22H2'; Build = 22621 }
            @{ Release = '23H2'; Build = 22631 }
        ) {
            Get-Windows11PatternFamily -DisplayVersion $Release -CurrentBuild $Build |
                Should -Be 'Pattern'
        }
    }

    Context 'Given 24H2 and 25H2 releases on Insider builds below 26000' {
        It 'Classifies <Release> build <Build> as Win24H2' -ForEach @(
            @{ Release = '24H2'; Build = 25999 }
            @{ Release = '25H2'; Build = 25999 }
        ) {
            Get-Windows11PatternFamily -DisplayVersion $Release -CurrentBuild $Build |
                Should -Be 'Win24H2'
        }
    }

    Context 'Given supported releases on retail and future builds at or above 26000' {
        It 'Classifies <Release> build <Build> as Win25H2' -ForEach @(
            @{ Release = '24H2'; Build = 26000 }
            @{ Release = '24H2'; Build = 26100 }
            @{ Release = '25H2'; Build = 26200 }
            @{ Release = '26H2'; Build = 26000 }
            @{ Release = '26H2'; Build = 26300 }
        ) {
            Get-Windows11PatternFamily -DisplayVersion $Release -CurrentBuild $Build |
                Should -Be 'Win25H2'
        }
    }

    Context 'Given release and build combinations with no supported pattern' {
        It 'Classifies <Release> build <Build> as Unsupported' -ForEach @(
            # 26H2 is only accepted on builds >= 26000; below that threshold it falls
            # through all branches because it is not listed for Win24H2.
            @{ Release = '26H2'; Build = 25999 }
            # Completely unknown release strings must never produce a patch attempt.
            @{ Release = 'Unknown'; Build = 26100 }
        ) {
            Get-Windows11PatternFamily -DisplayVersion $Release -CurrentBuild $Build |
                Should -Be 'Unsupported'
        }
    }

    Context 'Given reports of 24H2 being rejected on build 26100 (regression #35 and #36)' {
        It 'Selects Win25H2 and does not fall back to Win24H2' {
            Get-Windows11PatternFamily -DisplayVersion '24H2' -CurrentBuild '26100' |
                Should -Be 'Win25H2'
        }
    }
}
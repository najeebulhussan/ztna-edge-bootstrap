#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName='Plan')]
param(
    [string]$Config = (Join-Path $PSScriptRoot 'examples\edge.json'),
    [Parameter(ParameterSetName='Plan')][switch]$Plan,
    [Parameter(Mandatory,ParameterSetName='Prepare')][switch]$Prepare,
    [Parameter(Mandatory,ParameterSetName='Check')][switch]$CheckCloud,
    [Parameter(Mandatory,ParameterSetName='Audit')][switch]$Audit,
    [Parameter(Mandatory,ParameterSetName='Audit')][string]$Node,
    [Parameter(ParameterSetName='Audit')][string]$OutFile,
    [Parameter(ParameterSetName='Audit')][string]$SignKey,
    [Parameter(ParameterSetName='Audit')][switch]$Remote,
    [Parameter(Mandatory,ParameterSetName='Apply')][switch]$Apply,
    [Parameter(ParameterSetName='Apply')][switch]$ConsoleReady
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$Core = Join-Path $Root 'lib\edge.py'
. (Join-Path $Root 'lib\windows.ps1')

if ($PSCmdlet.ParameterSetName -eq 'Plan') {
    $Interpreter = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($env:ProgramFiles -and (Test-Path "$env:ProgramFiles\ZTNA-Edge\python\python.exe")) {
        $Python = "$env:ProgramFiles\ZTNA-Edge\python\python.exe"
    } elseif ($Interpreter) {
        $Python = $Interpreter.Source
    } else {
        throw 'Plan needs Python 3.10+ or an initial -Prepare from an elevated Windows PowerShell console.'
    }
    Invoke-Policy plan
    return
}

if ($Apply -and !$ConsoleReady) { throw 'Verify SSH keys and recovery access, then pass -ConsoleReady.' }
Assert-Server
$State = "$env:ProgramFiles\ZTNA-Edge"
$Python = "$State\python\python.exe"
if ($Audit) {
    if (!(Test-Path $Python)) { throw 'Run -Prepare first.' }
    $AuditArgs = @('-I', '-B', "$Root\audit.py", 'collect', '--config', $Config, '--node', $Node)
    if ($OutFile) { $AuditArgs += @('--out', $OutFile) }
    if ($SignKey) { $AuditArgs += @('--sign-key', $SignKey) }
    if ($Remote) { $AuditArgs += '--remote' }
    & $Python @AuditArgs
    exit $LASTEXITCODE
}
if ($CheckCloud) {
    if (!(Test-Path $Python)) { throw 'Run -Prepare first.' }
    Invoke-Policy check
    return
}
Initialize-PrivateDirectory $State
$Lock = [IO.File]::Open("$State\apply.lock", 'OpenOrCreate', 'ReadWrite', 'None')
try {
    Install-Runtime
    if ($Prepare) {
        Write-Host "READY  Place secrets in $State and the administrator public key in $env:ProgramData\ssh."
        return
    }
    Copy-Item -LiteralPath $Config -Destination "$State\run.json" -Force
    $Config = "$State\run.json"
    $Settings = Invoke-Policy settings | ConvertFrom-Json
    if ($Settings.tunnel) { Invoke-Policy check }
    if ($Settings.mesh -and !(Test-Path "$State\tailscale.key") -and
        !(Test-Path "$env:ProgramFiles\Tailscale\tailscale.exe")) { throw 'Missing tailscale.key.' }
    $AdminKeys = "$env:ProgramData\ssh\administrators_authorized_keys"
    if (!(Test-Path $AdminKeys -PathType Leaf)) { throw "Provide $AdminKeys first." }
    Install-Engine
    Set-SecureShell $Settings.source
    if ($Settings.mesh) { Set-Mesh $Settings }
    if ($Settings.tunnel) { Set-Tunnel }
    Write-Host 'DONE   Test a second SSH session and check service health before sign-out.'
} finally {
    $Lock.Dispose()
}

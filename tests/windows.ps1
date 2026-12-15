#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Root = Split-Path $PSScriptRoot
foreach ($File in @('bootstrap.ps1', 'lib\windows.ps1','lib\inspect.ps1')) {
    $Problems = $null
    [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $Root $File), [ref]$null, [ref]$Problems)
    if ($Problems) { throw ($Problems | Out-String) }
}
$Preview = (& "$Root\bootstrap.ps1" -Plan -Config "$Root\examples\gateway.json") -join ' '
if ($Preview -notmatch 'Access JWT required' -or $Preview -notmatch '--advertise-exit-node=true') {
    throw 'Incomplete PowerShell plan.'
}
$Rejected = $false
try { & "$Root\bootstrap.ps1" -Apply } catch { $Rejected = $_.Exception.Message -like '*-ConsoleReady*' }
if (!$Rejected) { throw 'Missing recovery acknowledgement was accepted.' }

. "$Root\lib\windows.ps1"
# Shadow all firewall commands in this scope. No calls to the real firewall.
$script:Created = 0
$script:Updated = 0
$script:Subnet = ''
function Get-NetFirewallRule($Name,$PolicyStore,$ErrorAction) {
    if ($Name -eq 'ZTNA-Edge-SSH' -and $script:Created) {
        [pscustomobject]@{Enabled='True'; Action='Allow'}
    }
}
function New-NetFirewallRule($Name,$RemoteAddress,$LocalPort,$Action) {
    if ($Name -ne 'ZTNA-Edge-SSH' -or $LocalPort -ne 22 -or $Action -ne 'Allow') { throw 'Wrong rule.' }
    $script:Created++
    $script:Subnet = $RemoteAddress
}
function Set-NetFirewallRule($RemoteAddress) {
    $script:Updated++
    $script:Subnet = $RemoteAddress
}
function Disable-NetFirewallRule {}
function Set-NetFirewallProfile($DefaultInboundAction) {
    if ($DefaultInboundAction -ne 'Block') { throw 'Inbound policy was weakened.' }
}
Set-EdgeFirewall '10.0.0.1/32'
Set-EdgeFirewall '10.0.0.2/32'
if ($script:Created -ne 1 -or $script:Updated -ne 1 -or $script:Subnet -ne '10.0.0.2/32') {
    throw 'Windows Firewall reconciliation failed.'
}
Write-Host 'PASS   Windows PowerShell parser, preview, apply guard and mock firewall'

# Exercise the actual read-only collector against synthetic Windows objects.
function Get-Service($Name) { [pscustomobject]@{Status='Running'} }
function Get-NetFirewallProfile($PolicyStore) {
    1..3 | ForEach-Object { [pscustomobject]@{Enabled='True'; DefaultInboundAction='Block'} }
}
function Get-NetFirewallRule($PolicyStore,$Direction,$Action,$Enabled) {
    [pscustomobject]@{Name='ZTNA-Edge-SSH'; Profile='Any'}
}
function Get-NetFirewallPortFilter { [pscustomobject]@{Protocol='TCP'; LocalPort=22} }
function Get-NetFirewallAddressFilter { [pscustomobject]@{RemoteAddress=@('10.0.0.2/32')} }
$Report = & "$Root\lib\inspect.ps1" | ConvertFrom-Json
if (!$Report.services.docker -or !$Report.firewall.baseline -or !$Report.firewall.rule -or
    $Report.firewall.addresses[0] -ne '10.0.0.2/32') { throw 'Unexpected Windows audit result.' }
Write-Host 'PASS   Windows audit collector with synthetic services and firewall objects'

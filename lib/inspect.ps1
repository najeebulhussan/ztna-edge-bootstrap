#Requires -Version 5.1
# Read only. Emit a small, fixed schema with no service command lines.
$ErrorActionPreference = 'Stop'
$Services = @{}
foreach ($Name in @('docker', 'Cloudflared')) {
    try {
        $Service = Get-Service -Name $Name
        $Services[$Name] = ($Service.Status -eq 'Running')
    } catch {
        $Services[$Name] = $null
    }
}
$Firewall = @{known = $false}
try {
    $Profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $Weak = @($Profiles | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' })
    $Allows = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Action Allow -Enabled True)
    $Managed = @($Allows | Where-Object { $_.Name -eq 'ZTNA-Edge-SSH' })
    $Stock = @($Allows | Where-Object { $_.Name -eq 'OpenSSH-Server-In-TCP' })
    $Valid = $false
    $Addresses = @()
    if ($Managed.Count -eq 1) {
        $Filter = $Managed[0] | Get-NetFirewallPortFilter
        $Addresses = @(($Managed[0] | Get-NetFirewallAddressFilter).RemoteAddress)
        $Valid = ($Managed[0].Profile -eq 'Any' -and $Filter.Protocol -eq 'TCP' -and
            (@($Filter.LocalPort) -join ',') -eq '22' -and $Stock.Count -eq 0)
    }
    $Firewall = @{
        known = $true
        baseline = ($Profiles.Count -eq 3 -and $Weak.Count -eq 0)
        rule = $Valid
        addresses = $Addresses
    }
} catch { $Firewall = @{known = $false} }
@{services=$Services; firewall=$Firewall} | ConvertTo-Json -Depth 5 -Compress

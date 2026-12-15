# Native Windows Server actions. Dot-sourcing this file performs no changes.
function Invoke-Policy([string]$Action) {
    $Parameters = @('-I', $Core, $Action, (Resolve-Path -LiteralPath $Config).ProviderPath)
    if ($Action -in @('sync','check')) { $Parameters += @('--state', $State) }
    if ($Action -eq 'settings' -and $env:SSH_CONNECTION) {
        $Parameters += @('--peer', ($env:SSH_CONNECTION -split ' ')[0])
    }
    & $Python @Parameters
    if ($LASTEXITCODE -ne 0) { throw "Policy operation failed ($Action)." }
}

function Assert-Server {
    if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Desktop' -or
        $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Use 64-bit Windows PowerShell 5.1.' }
    $Principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator.' }
    $System = Get-CimInstance Win32_OperatingSystem
    if ($System.ProductType -ne 3 -or [int]$System.BuildNumber -notin @(20348,26100)) {
        throw 'Target a standalone or member Windows Server 2022 or 2025 host.'
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

function Set-PrivateAcl([string]$Path) {
    $Item = Get-Item -LiteralPath $Path -Force
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected link at $Path." }
    $Admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $System = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    if ($Item.PSIsContainer) {
        $Acl = [Security.AccessControl.DirectorySecurity]::new()
        $Inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    } else {
        $Acl = [Security.AccessControl.FileSecurity]::new()
        $Inheritance = [Security.AccessControl.InheritanceFlags]::None
    }
    $Acl.SetOwner($Admins)
    $Acl.SetAccessRuleProtection($true, $false)
    foreach ($Identity in @($System,$Admins)) {
        $Rule = [Security.AccessControl.FileSystemAccessRule]::new($Identity,'FullControl',$Inheritance,'None','Allow')
        $Acl.AddAccessRule($Rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $Acl
}

function Initialize-PrivateDirectory([string]$Path) {
    if (!(Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path | Out-Null }
    Set-PrivateAcl $Path
    foreach ($Name in @('cf-api.token','tailscale.key','tunnel.token','tunnel.next')) {
        if (Test-Path "$Path\$Name") { Set-PrivateAcl "$Path\$Name" }
    }
}

function Save-VerifiedFile([string]$Url, [string]$Path, [string]$Digest) {
    if ($Digest -notmatch '^[a-f0-9]{64}$') { throw 'Missing or malformed SHA-256 digest.' }
    if ((Test-Path $Path) -and (Get-FileHash $Path -Algorithm SHA256).Hash -eq $Digest) { return }
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile "$Path.part" -TimeoutSec 240
    if ((Get-FileHash "$Path.part" -Algorithm SHA256).Hash -ne $Digest) {
        Remove-Item "$Path.part" -Force
        throw 'Download did not match the expected SHA-256 digest.'
    }
    Move-Item -LiteralPath "$Path.part" -Destination $Path -Force
}

function Install-Runtime {
    $Version = '3.14.11'
    if ((Test-Path $Python) -and (Test-Path "$State\python\$Version.ready")) { return }
    $Url = "https://www.python.org/ftp/python/$Version/python-$Version-embed-amd64.zip"
    $Digest = '52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964'
    Save-VerifiedFile $Url "$State\python.zip" $Digest
    Expand-Archive "$State\python.zip" -DestinationPath "$State\python" -Force
    & $Python -I -c 'import ssl, json, ipaddress, urllib.request'
    if ($LASTEXITCODE -ne 0) { throw 'Embedded Python verification failed.' }
    New-Item -ItemType File -Path "$State\python\$Version.ready" -Force | Out-Null
}

function Start-AtBoot([string]$Name) {
    $Service = Get-Service -Name $Name
    if ($Service.StartType -ne 'Automatic') { Set-Service -Name $Name -StartupType Automatic }
    if ($Service.Status -ne 'Running') { Start-Service -Name $Name }
    (Get-Service -Name $Name).WaitForStatus('Running',[TimeSpan]::FromSeconds(45))
}

function Install-Engine {
    if (!(Get-WindowsFeature -Name Containers).Installed) {
        $Result = Install-WindowsFeature -Name Containers
        if (!$Result.Success) { throw 'Containers feature installation failed.' }
        if ($Result.RestartNeeded -ne 'No') { throw 'Restart Windows and run the same apply command again.' }
    }
    if (!(Get-Service docker -ErrorAction SilentlyContinue)) {
        $Url = 'https://download.docker.com/win/static/stable/x86_64/docker-29.10.2.zip'
        $Manifest = Invoke-WebRequest -UseBasicParsing -Uri "$Url.sha256" -TimeoutSec 60
        $Digest = ([Text.Encoding]::ASCII.GetString($Manifest.RawContentStream.ToArray()).Trim() -split '\s+')[0]
        Save-VerifiedFile $Url "$State\docker.zip" $Digest
        $Bin = "$env:ProgramFiles\Docker"
        if (Test-Path "$Bin\dockerd.exe") { throw 'An unregistered Docker installation exists. Review it first.' }
        Expand-Archive "$State\docker.zip" -DestinationPath $env:ProgramFiles -Force
        & "$Bin\dockerd.exe" --register-service
        if ($LASTEXITCODE -ne 0) { throw 'Docker service registration failed.' }
        $MachinePath = [Environment]::GetEnvironmentVariable('Path','Machine')
        if ($Bin -notin ($MachinePath -split ';')) {
            [Environment]::SetEnvironmentVariable('Path',"$MachinePath;$Bin",'Machine')
        }
    }
    Start-AtBoot docker
}

function Set-SecureShell {
    $Capability = 'OpenSSH.Server~~~~0.0.1.0'
    if ((Get-WindowsCapability -Online -Name $Capability).State -ne 'Installed') {
        $Result = Add-WindowsCapability -Online -Name $Capability
        if ($Result.RestartNeeded) { throw 'Restart and apply again to finish OpenSSH installation.' }
    }
    $Bin = "$env:WINDIR\System32\OpenSSH"
    Set-PrivateAcl $AdminKeys
    & "$Bin\ssh-keygen.exe" -lf $AdminKeys | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Provide a valid administrator SSH public key.' }
    & "$Bin\ssh-keygen.exe" -A
    if ($LASTEXITCODE -ne 0) { throw 'SSH host key generation failed.' }
    $Target = "$env:ProgramData\ssh\sshd_config"
    $Candidate = "$Root\lib\sshd-windows.conf"
    & "$Bin\sshd.exe" -t -f $Candidate
    if ($LASTEXITCODE -ne 0) { throw 'Candidate SSH configuration is invalid.' }
    $Existing = Test-Path $Target
    if ($Existing -and (Get-FileHash $Target).Hash -eq (Get-FileHash $Candidate).Hash) {
        Start-AtBoot sshd
        return
    }
    if ($Existing) { Copy-Item $Target "$State\sshd.previous" -Force }
    try {
        Copy-Item $Candidate $Target -Force
        Set-PrivateAcl $Target
        & "$Bin\sshd.exe" -t
        if ($LASTEXITCODE -ne 0) { throw 'SSH configuration failed validation.' }
        Set-Service sshd -StartupType Automatic
        Restart-Service sshd
        Start-AtBoot sshd
    } catch {
        if ($Existing) {
            Copy-Item "$State\sshd.previous" $Target -Force
            Restart-Service sshd
        } else {
            Remove-Item $Target -Force
        }
        throw
    }
}

function Set-EdgeFirewall([string]$Source) {
    $Name = 'ZTNA-Edge-SSH'
    $Rule = @{
        Name = $Name
        Enabled = 'True'
        Profile = 'Any'
        Direction = 'Inbound'
        Action = 'Allow'
        Protocol = 'TCP'
        LocalPort = 22
        RemoteAddress = $Source
    }
    if (Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue) {
        Set-NetFirewallRule @Rule | Out-Null
    } else {
        New-NetFirewallRule @Rule -DisplayName 'ZTNA Edge SSH management' | Out-Null
    }
    Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue |
        Disable-NetFirewallRule | Out-Null
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block
    $Active = Get-NetFirewallRule -Name $Name -PolicyStore ActiveStore
    if ($Active.Enabled -ne 'True' -or $Active.Action -ne 'Allow') { throw 'Review effective firewall policy.' }
    Write-Host "RULE   SSH management from $Source. Review any additional GPO or local allows."
}

function Get-MeshStatus([string]$Exe) {
    try {
        $Response = & $Exe status --json 2>$null | ConvertFrom-Json
        if ($Response) { return $Response.BackendState }
    } catch { return 'Unknown' }
    return 'Unknown'
}

function Set-Mesh($Policy) {
    $Exe = "$env:ProgramFiles\Tailscale\tailscale.exe"
    if (!(Test-Path $Exe)) {
        $Msi = "$State\tailscale.msi"
        $Url = 'https://pkgs.tailscale.com/stable/tailscale-setup-1.106.5-amd64.msi'
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Msi -TimeoutSec 240
        $Signature = Get-AuthenticodeSignature -FilePath $Msi
        if ($Signature.Status -ne 'Valid' -or $Signature.SignerCertificate.Subject -notmatch 'CN="?Tailscale Inc\.?"?(,|$)') {
            throw 'Invalid Tailscale publisher signature.'
        }
        $Arguments = '/i "{0}" /qn /norestart' -f $Msi
        $Setup = Start-Process msiexec.exe -ArgumentList $Arguments -Wait -PassThru
        if ($Setup.ExitCode -eq 3010) { throw 'Restart Windows and reapply after Tailscale installation.' }
        if ($Setup.ExitCode -ne 0) { throw 'Tailscale setup failed.' }
    }
    Start-AtBoot Tailscale
    for ($Try = 0; $Try -lt 15; $Try++) {
        $Status = Get-MeshStatus $Exe
        if ($Status -in @('Running','NeedsLogin','Stopped','NeedsMachineAuth')) { break }
        Start-Sleep -Seconds 1
    }
    if ($Status -eq 'NeedsLogin') {
        if (!(Test-Path "$State\tailscale.key")) { throw 'Supply a Tailscale enrollment key.' }
        & $Exe up "--auth-key=file:$State\tailscale.key" --timeout=60s --unattended=true
        if ($LASTEXITCODE -ne 0) { throw 'Tailscale sign-in failed.' }
    }
    if ((Get-MeshStatus $Exe) -ne 'Running') { throw 'Review Tailscale sign-in and device approval.' }
    $ExitFlag = $Policy.exit.ToString().ToLowerInvariant()
    & $Exe set "--advertise-routes=$($Policy.routes)" "--advertise-exit-node=$ExitFlag" --unattended=true
    if ($LASTEXITCODE -ne 0) { throw 'Tailscale advertisement failed.' }
}

function Set-Tunnel {
    if (Get-Service cloudflared -ErrorAction SilentlyContinue) { throw 'Review the existing cloudflared service first.' }
    $Exe = "$State\cloudflared.exe"
    $Url = 'https://github.com/cloudflare/cloudflared/releases/download/2026.12.0/cloudflared-windows-amd64.exe'
    $Digest = 'd0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba'
    Save-VerifiedFile $Url $Exe $Digest
    $Name = 'ZTNA-Cloudflared'
    $Command = '"{0}" tunnel --no-autoupdate run --token-file "{1}\tunnel.token"' -f $Exe,$State
    $Existing = Get-CimInstance Win32_Service -Filter "Name='$Name'"
    if ($Existing -and $Existing.PathName -ne $Command) { throw 'Tunnel service path drift. Review before applying.' }
    Invoke-Policy sync
    if (Test-Path "$State\tunnel.next") {
        New-Item "$State\restart-needed" -ItemType File -Force | Out-Null
        Move-Item "$State\tunnel.next" "$State\tunnel.token" -Force
    }
    Set-PrivateAcl "$State\tunnel.token"
    if (!$Existing) {
        New-Service -Name $Name -BinaryPathName $Command -DisplayName 'ZTNA Edge Cloudflare Tunnel' -StartupType Automatic | Out-Null
    } elseif (Test-Path "$State\restart-needed") {
        Restart-Service -Name $Name
    }
    Start-AtBoot $Name
    if (Test-Path "$State\restart-needed") { Remove-Item "$State\restart-needed" }
}

<#
    xdc4ssh.ps1
    Installs and configures OpenSSH Server on Windows Server 2016 / 2019 /
    2022 / 2025, installs the keys in $DefaultKeys, then asks for more.

    Run as Administrator, either:
      [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm https://raw.githubusercontent.com/smdmn/xdc4ssh/main/xdc4ssh.ps1 | iex
    or, after downloading:
      powershell -ExecutionPolicy Bypass -File .\xdc4ssh.ps1
#>

# Public keys always installed, before any you paste at the prompt
$DefaultKeys = @(
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBzvA9wH7lQMUSmEhuiDCrFcRsvAAq1Bk4EJURCEweig'
)

function Install-OpenSSHServer {

    $ErrorActionPreference = 'Stop'

    # --- 0. Must be elevated -------------------------------------------------
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host "ERROR: run this from an elevated PowerShell (Run as Administrator)." -ForegroundColor Red
        return
    }

    # SIDs, so this works on non-English Windows too
    $SidAdmins = '*S-1-5-32-544'   # BUILTIN\Administrators
    $SidSystem = '*S-1-5-18'       # NT AUTHORITY\SYSTEM

    # --- OS detection --------------------------------------------------------
    # Server 2016 = build 14393 (no built-in OpenSSH -> GitHub MSI)
    # Server 2019 = 17763, 2022 = 20348, 2025 = 26100 (OpenSSH is a Windows capability;
    # on 2025 it is usually preinstalled but the service is disabled)
    $os    = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    Write-Host "`nDetected: $($os.Caption) (build $build)" -ForegroundColor Cyan
    if ($build -lt 14393) {
        Write-Host "ERROR: unsupported OS. This script supports Windows Server 2016 / 2019 / 2022 / 2025." -ForegroundColor Red
        return
    }
    if (-not [Environment]::Is64BitOperatingSystem) {
        Write-Host "ERROR: 64-bit Windows is required." -ForegroundColor Red
        return
    }

    # --- 1. Install OpenSSH Server -------------------------------------------
    Write-Host "`n[1/5] Installing OpenSSH Server..." -ForegroundColor Cyan
    if (Get-Service sshd -ErrorAction SilentlyContinue) {
        Write-Host "      Already installed (sshd service exists)."
    }
    elseif ($build -lt 17763) {
        # Server 2016: install Win32-OpenSSH from GitHub
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $fallbackUrl = 'https://github.com/PowerShell/Win32-OpenSSH/releases/download/v9.5.0.0p1-Beta/OpenSSH-Win64-v9.5.0.0.msi'
        try {
            $rel = Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/PowerShell/Win32-OpenSSH/releases/latest'
            $msiUrl = ($rel.assets | Where-Object name -match '^OpenSSH-Win64.*\.msi$' | Select-Object -First 1).browser_download_url
            if (-not $msiUrl) { $msiUrl = $fallbackUrl }
        } catch {
            $msiUrl = $fallbackUrl
        }
        $msi = Join-Path $env:TEMP 'OpenSSH-Win64.msi'
        try {
            Write-Host "      Downloading $msiUrl"
            $ProgressPreference = 'SilentlyContinue'   # makes Invoke-WebRequest much faster on PS 5.1
            Invoke-WebRequest -UseBasicParsing -Uri $msiUrl -OutFile $msi
            Write-Host "      Installing MSI..."
            $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart" -Wait -PassThru
            if ($p.ExitCode -notin 0, 3010) { throw "msiexec exit code $($p.ExitCode)" }
            Remove-Item $msi -Force -ErrorAction SilentlyContinue
            Write-Host "      Installed."
        } catch {
            Write-Host "ERROR: OpenSSH MSI install failed: $($_.Exception.Message)" -ForegroundColor Red
            Write-Host "       If the server has no internet, copy the MSI from https://github.com/PowerShell/Win32-OpenSSH/releases," -ForegroundColor Yellow
            Write-Host "       install it with: msiexec /i OpenSSH-Win64-<ver>.msi /qn  and re-run this script." -ForegroundColor Yellow
            return
        }
    }
    else {
        # Server 2019 / 2022 / 2025: Windows capability
        $cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'
        if ($cap.State -eq 'Installed') {
            Write-Host "      Already installed."
        } else {
            try {
                Add-WindowsCapability -Online -Name $cap.Name | Out-Null
                Write-Host "      Installed."
            } catch {
                Write-Host "ERROR: Add-WindowsCapability failed: $($_.Exception.Message)" -ForegroundColor Red
                Write-Host "       If this server uses WSUS or has no internet, it can't download the feature." -ForegroundColor Yellow
                Write-Host "       Install the Win32-OpenSSH MSI from https://github.com/PowerShell/Win32-OpenSSH/releases and re-run." -ForegroundColor Yellow
                return
            }
        }
    }
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
        Write-Host "ERROR: sshd service not found after install." -ForegroundColor Red
        return
    }

    # --- 2. Service ----------------------------------------------------------
    Write-Host "`n[2/5] Starting sshd and setting it to Automatic..." -ForegroundColor Cyan
    Set-Service -Name sshd -StartupType Automatic
    Start-Service sshd   # first start also generates host keys and C:\ProgramData\ssh

    # --- 3. Firewall ---------------------------------------------------------
    Write-Host "`n[3/5] Checking firewall rule for TCP 22..." -ForegroundColor Cyan
    # The rule the OpenSSH install creates can be limited to the Private profile, which
    # blocks SSH on domain-joined servers. Domain controllers also often sit on Public,
    # because network detection runs before AD DS is up. So cover Domain and Private
    # plus whatever profile the server's networks are on right now.
    $profiles = @('Domain', 'Private') + @(Get-ActiveFirewallProfiles) | Select-Object -Unique
    $rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    if ($rule) {
        Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -Enabled True -Profile $profiles
        Write-Host "      Rule exists; enabled for: $($profiles -join ', ')."
    } else {
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' `
            -Enabled True -Profile $profiles -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
        Write-Host "      Rule created for: $($profiles -join ', ')."
    }
    if ($profiles -contains 'Public') {
        Write-Host "      WARNING: a network is on the Public profile, so SSH is now open on Public too." -ForegroundColor Yellow
        Write-Host "      On a domain-joined server this usually means network detection ran before the domain" -ForegroundColor Yellow
        Write-Host "      was reachable. Fix it with: Restart-Service NlaSvc -Force" -ForegroundColor Yellow
    }

    # --- 4. Default shell = PowerShell ---------------------------------------
    Write-Host "`n[4/5] Setting PowerShell as the default SSH shell..." -ForegroundColor Cyan
    if (-not (Test-Path 'HKLM:\SOFTWARE\OpenSSH')) { New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null }
    New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell `
        -Value "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -PropertyType String -Force | Out-Null

    # --- 5. Public key(s) ----------------------------------------------------
    Write-Host "`n[5/5] SSH public key setup" -ForegroundColor Cyan
    $isAdminAccount = Read-Host "Will you log in with an Administrator account? [Y/n]"
    if ($isAdminAccount -match '^(n|no)$') {
        $user = Read-Host "Local username to log in as"
        $profilePath = (Get-CimInstance Win32_UserProfile |
            Where-Object { $_.LocalPath -match "\\$([regex]::Escape($user))$" } |
            Select-Object -First 1).LocalPath
        if (-not $profilePath) { $profilePath = "C:\Users\$user" }
        $sshDir  = Join-Path $profilePath '.ssh'
        $keyFile = Join-Path $sshDir 'authorized_keys'
        if (-not (Test-Path $sshDir)) { New-Item -ItemType Directory -Path $sshDir -Force | Out-Null }
    } else {
        # Default sshd_config: members of Administrators use this file, NOT ~\.ssh\authorized_keys
        $user    = $null
        $keyFile = "$env:ProgramData\ssh\administrators_authorized_keys"
    }

    # A list, so the $addKey script block below can add to it
    $existing = New-Object 'System.Collections.Generic.List[string]'
    if (Test-Path $keyFile) { Get-Content $keyFile | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { $existing.Add($_) } }

    # authorized_keys must be UTF-8 without BOM
    $addKey = {
        param($key)
        if ($existing -ccontains $key) { return $false }
        # start on a new line if the existing file doesn't end with one
        $prefix = ''
        if ((Test-Path $keyFile) -and (Get-Item $keyFile).Length -gt 0) {
            $raw = [IO.File]::ReadAllText($keyFile)
            if (-not $raw.EndsWith("`n")) { $prefix = "`r`n" }
        }
        [IO.File]::AppendAllText($keyFile, "$prefix$key`r`n", (New-Object Text.UTF8Encoding($false)))
        $existing.Add($key)
        return $true
    }

    $added = 0
    foreach ($key in $DefaultKeys) {
        $b64   = $key.Split(' ')[1]
        $label = "$($key.Split(' ')[0]) ...$($b64.Substring($b64.Length - 8))"
        if (& $addKey $key) {
            $added++
            Write-Host "      Default key added: $label" -ForegroundColor Green
        } else {
            Write-Host "      Default key already present: $label"
        }
    }

    while ($true) {
        Write-Host ""
        $key = (Read-Host "Paste another SSH public key (ssh-ed25519 / ssh-rsa / ecdsa-...), or press Enter to finish").Trim()
        if (-not $key) { break }
        if ($key -notmatch '^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp\d+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]+') {
            Write-Host "      That doesn't look like a public key (it should be the .pub file contents). Try again." -ForegroundColor Yellow
            continue
        }
        if (& $addKey $key) {
            $added++
            Write-Host "      Key added." -ForegroundColor Green
        } else {
            Write-Host "      Key already present, skipped." -ForegroundColor Yellow
        }
    }

    if (Test-Path $keyFile) {
        # sshd ignores the file if the permissions are too open
        if ($user) {
            icacls.exe $keyFile /inheritance:r /grant "${user}:F" /grant "${SidSystem}:F" /grant "${SidAdmins}:F" | Out-Null
        } else {
            icacls.exe $keyFile /inheritance:r /grant "${SidAdmins}:F" /grant "${SidSystem}:F" | Out-Null
        }
    }

    Restart-Service sshd

    # --- Summary -------------------------------------------------------------
    # IP of the interface that holds the default route; else the first usable IPv4
    $ip = $null
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
    if ($route) {
        $ip = (Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
    }
    if (-not $ip) {
        $ip = (Get-NetIPAddress -AddressFamily IPv4 |
            Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
            Select-Object -First 1).IPAddress
    }
    $listening = Get-NetTCPConnection -LocalPort 22 -State Listen -ErrorAction SilentlyContinue

    # Is the rule effective on every profile the server is on, and does nothing block 22?
    $active      = @(Get-ActiveFirewallProfiles)
    $ruleNow     = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    $ruleProfile = if ($ruleNow) { "$($ruleNow.Profile)" } else { '' }
    $uncovered   = @($active | Where-Object { $ruleProfile -ne 'Any' -and $ruleProfile -notmatch $_ })
    $blockRules  = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue |
        Where-Object {
            $pf = $_ | Get-NetFirewallPortFilter
            $pf.Protocol -in 'TCP', 'Any' -and ($pf.LocalPort -contains '22' -or $pf.LocalPort -contains 'Any')
        })

    $loginUser = if ($user) { $user } else { $env:USERNAME }

    Write-Host "`n================ Done ================" -ForegroundColor Green
    Write-Host "sshd service : $((Get-Service sshd).Status)"
    Write-Host "Port 22      : $(if ($listening) { 'listening' } else { 'NOT listening' })"
    Write-Host "Network      : $((Get-NetConnectionProfile | ForEach-Object { "$($_.InterfaceAlias)=$($_.NetworkCategory)" }) -join ', ')"
    Write-Host "Rule profile : $ruleProfile"
    Write-Host "Keys added   : $added  ->  $keyFile"
    Write-Host "Connect with : ssh $loginUser@$ip"
    $ok = $listening -and $ruleNow -and -not $uncovered -and -not $blockRules
    if ($ok) {
        Write-Host "Reachable    : yes (as far as this server's firewall is concerned)" -ForegroundColor Green
    } else {
        Write-Host "Reachable    : NO" -ForegroundColor Red
        if (-not $listening) { Write-Host "  - sshd is not listening on port 22" -ForegroundColor Red }
        if (-not $ruleNow)   { Write-Host "  - firewall rule OpenSSH-Server-In-TCP is missing" -ForegroundColor Red }
        if ($uncovered)      { Write-Host "  - the rule doesn't cover active profile(s): $($uncovered -join ', ')" -ForegroundColor Red }
        foreach ($b in $blockRules) { Write-Host "  - block rule on port 22: $($b.DisplayName) [$($b.Profile)]" -ForegroundColor Red }
    }
    Write-Host "======================================`n" -ForegroundColor Green
}

function Get-ActiveFirewallProfiles {
    # Firewall profile names (Domain / Private / Public) for the connected networks
    Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
        switch ("$($_.NetworkCategory)") {
            'DomainAuthenticated' { 'Domain' }
            'Private'             { 'Private' }
            'Public'              { 'Public' }
        }
    } | Select-Object -Unique
}

Install-OpenSSHServer

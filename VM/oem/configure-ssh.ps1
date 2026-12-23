#Requires -RunAsAdministrator
<#
    Install and configure OpenSSH Server inside the LitterBox Windows guest.

    Key-only authentication for the sandbox account, sshd on port 22 with
    automatic start, and PowerShell as the login shell. Idempotent: it is
    called from oem/install.ps1 during provisioning and is safe to rerun on a
    live guest.

    The host publishes guest port 22 as 2222 (see run.sh); dockurr only
    forwards ports listed in USER_PORTS, which is where 22 is added.
#>
param(
    [Parameter(Mandatory = $true)][string]$AuthorizedKeysFile,
    [string]$ConfigSource = (Join-Path $PSScriptRoot 'sshd_config'),
    [string]$User,
    [string]$LogPath = (Join-Path $env:TEMP 'litterbox-ssh.log')
)

$ErrorActionPreference = 'Stop'

function Write-Log {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Write-Host $line
    try {
        Add-Content -LiteralPath $LogPath -Value $line -ErrorAction Stop
    }
    catch {
        Write-Host "[!] cannot write $LogPath : $($_.Exception.Message)"
    }
}

if (-not $User) {
    $winlogon = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    $User = $winlogon.DefaultUserName
}
if (-not $User) {
    throw 'Cannot determine the sandbox account; pass -User.'
}

Write-Log "Configuring OpenSSH server for '$User'"

$publicKey = (Get-Content -LiteralPath $AuthorizedKeysFile -Raw).Trim()
if ($publicKey -notmatch '^(ssh-|ecdsa-sha2-)') {
    throw "No SSH public key found in $AuthorizedKeysFile"
}

# 1. Server binaries. Windows 10 ships OpenSSH.Server as an on-demand
# capability; fall back to Chocolatey when the capability cannot be added.
$capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction SilentlyContinue
if (-not $capability -or $capability.State -ne 'Installed') {
    Write-Log 'Installing OpenSSH.Server capability'
    try {
        Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction Stop | Out-Null
    }
    catch {
        Write-Log "Capability install failed: $($_.Exception.Message)"
        if (-not (Get-Command choco -ErrorAction SilentlyContinue)) { throw }
        choco install openssh -y --params '/SSHServerFeature' --no-progress | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "choco install openssh failed with exit code $LASTEXITCODE" }
    }
}
Write-Log "OpenSSH.Server capability state: $((Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0').State)"

# 2. sshd_config. The shipped config is authoritative; if it is unavailable,
# prepend key-only directives to the existing file (first value wins).
$sshdDir = Join-Path $env:ProgramData 'ssh'
$sshdConfig = Join-Path $sshdDir 'sshd_config'
$adminKeys = Join-Path $sshdDir 'administrators_authorized_keys'
$userKeys = Join-Path (Join-Path 'C:\Users' $User) '.ssh\authorized_keys'
New-Item -ItemType Directory -Path $sshdDir -Force | Out-Null

if ($ConfigSource -and (Test-Path -LiteralPath $ConfigSource)) {
    Copy-Item -LiteralPath $ConfigSource -Destination $sshdConfig -Force
    Write-Log "Installed sshd_config from $ConfigSource"
}
elseif (Test-Path -LiteralPath $sshdConfig) {
    $existing = @(Get-Content -LiteralPath $sshdConfig | Where-Object {
        $_ -notmatch '^\s*#?\s*(PubkeyAuthentication|PasswordAuthentication|AuthenticationMethods)\b'
    })
    $header = @(
        '# LitterBox sandbox: public-key authentication only',
        'PubkeyAuthentication yes',
        'PasswordAuthentication no',
        'AuthenticationMethods publickey'
    )
    Set-Content -LiteralPath $sshdConfig -Value ($header + $existing) -Encoding ASCII
    Write-Log 'Prepended key-only directives to the existing sshd_config'
}
else {
    throw "sshd_config missing at $sshdConfig and no -ConfigSource provided"
}

# 3. Authorized keys. Windows OpenSSH reads administrators_authorized_keys for
# accounts in the local Administrators group (the sandbox account is one), so
# both locations are seeded; sshd picks the matching one.
Set-Content -LiteralPath $adminKeys -Value $publicKey -Encoding ASCII
& icacls $adminKeys /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed for $adminKeys" }
Write-Log "Wrote $adminKeys (Administrators/SYSTEM only)"

if (Test-Path -LiteralPath (Split-Path -Parent (Split-Path -Parent $userKeys))) {
    $userDir = Split-Path -Parent $userKeys
    New-Item -ItemType Directory -Path $userDir -Force | Out-Null
    Set-Content -LiteralPath $userKeys -Value $publicKey -Encoding ASCII
    $userSid = (Get-LocalUser -Name $User -ErrorAction SilentlyContinue).SID.Value
    if ($userSid) {
        # "*$userSid:F" would parse as the scope-qualified variable $userSid:F.
        & icacls $userKeys /inheritance:r /grant "*${userSid}:F" /grant '*S-1-5-18:F' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls failed for $userKeys" }
    }
    Write-Log "Wrote $userKeys"
}
else {
    Write-Log "Profile for '$User' not present yet; only the administrators key file was written"
}

# 4. Service and firewall.
Set-Service -Name sshd -StartupType Automatic
$service = Get-Service -Name sshd
if ($service.Status -eq 'Running') {
    Restart-Service -Name sshd
}
else {
    Start-Service -Name sshd
}
Write-Log "sshd service: $((Get-Service sshd).Status), start type $((Get-Service sshd).StartType)"

# Windows creates the OpenSSH rule for the Private profile only. A cloned
# guest gets a new network profile (often Public) and would silently block
# SSH, so widen the rule to every profile and mark the current network Private.
$rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
if (-not $rule) {
    $rule = Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match '^OpenSSH SSH Server \(sshd\)' } |
        Select-Object -First 1
}
if ($rule) {
    Set-NetFirewallRule -Name $rule.Name -Profile Any -Enabled True | Out-Null
    Write-Log "enabled firewall rule $($rule.Name) on all profiles"
}
else {
    New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' `
        -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -Profile Any | Out-Null
    Write-Log 'Created firewall rule OpenSSH-Server-In-TCP'
}
try {
    Get-NetConnectionProfile -ErrorAction Stop |
        Set-NetConnectionProfile -NetworkCategory Private -ErrorAction Stop
}
catch {
    Write-Log "could not set network profile to Private: $($_.Exception.Message)"
}
Write-Log 'Updated OpenSSH firewall rule and network profile'

# 5. PowerShell as the interactive shell (cmd.exe is useless for admin work).
$shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -PropertyType String `
    -Value $shell -Force | Out-Null
Write-Log "DefaultShell set to $shell"

# 6. Confirm the listener came back before reporting success.
$listening = $false
for ($attempt = 0; $attempt -lt 15; $attempt++) {
    if (Get-NetTCPConnection -LocalPort 22 -State Listen -ErrorAction SilentlyContinue) {
        $listening = $true
        break
    }
    Start-Sleep -Seconds 1
}
if (-not $listening) {
    throw 'sshd is not listening on port 22'
}
Write-Log 'sshd is listening on port 22'
Write-Log 'OpenSSH configuration complete'

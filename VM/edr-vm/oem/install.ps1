#Requires -RunAsAdministrator
<#
    Provision the LitterBox EDR Windows guest.

    Runs from C:\OEM\install.bat at first logon (dockurr bakes /oem into the
    install media), or over SSH from edr-vm/setup-{fibratus,elastic}.sh.
    Produces a box that is:

      * a Fibratus endpoint (default) or an Elastic Defend endpoint enrolled
        in the local Fleet Server, and
      * a Whiskers sensor LitterBox can dispatch payloads to.

    Backend selection comes from -Backend, then the edr-backend marker staged
    on \\host.lan\Data, then the available assets (Fibratus MSI wins). Stack
    values (Fleet URL, enrollment token, CA) and installers are read from
    \\host.lan\Data with C:\OEM as the offline fallback.
#>
param(
    [ValidateSet('auto', 'elastic', 'fibratus')]
    [string]$Backend = 'auto'
)
$ErrorActionPreference = 'Stop'

$Config = @{
    OemDir      = 'C:\OEM'
    ShareDir    = '\\host.lan\Data'
    AgentDir    = 'C:\OEM\elastic-agent'
    WhiskersDir = 'C:\Whiskers'
    Whiskers    = 'C:\Whiskers\Whiskers.exe'
    LogFile     = 'C:\OEM\install.log'
    EnrollFile  = 'C:\OEM\enroll.cfg'
}

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    try { Add-Content -LiteralPath $Config.LogFile -Value $line -ErrorAction Stop } catch { }
}

# PS 5.1 turns native stderr into a terminating error under $ErrorActionPreference='Stop'.
# Run native tools with Continue and return output + exit code explicitly.
function Invoke-Native {
    param([scriptblock]$Command)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Command 2>&1
        return [pscustomobject]@{ Output = $output; ExitCode = $LASTEXITCODE }
    }
    finally { $ErrorActionPreference = $prevEap }
}

# Prefers the live share (the SMB mount dockurr exports as \\host.lan\Data) so
# the stack can be re-bootstrapped without reinstalling the guest.
function Resolve-Asset {
    param([string]$Name)
    $shared = Join-Path $Config.ShareDir $Name
    if (Test-Path -LiteralPath $shared) { return $shared }
    $local = Join-Path $Config.OemDir $Name
    if (Test-Path -LiteralPath $local) { return $local }
    throw "$Name not found in $($Config.ShareDir) or $($Config.OemDir)"
}

function Get-FibratusMsi {
    foreach ($dir in @($Config.ShareDir, $Config.OemDir)) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $msi = Get-ChildItem -LiteralPath $dir -Filter 'fibratus-*-amd64.msi' -File -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($msi) { return $msi.FullName }
    }
    return $null
}

function Resolve-Backend {
    param([string]$Requested)
    if ($Requested -ne 'auto') { return $Requested }
    foreach ($path in @((Join-Path $Config.ShareDir 'edr-backend'), (Join-Path $Config.OemDir 'edr-backend'))) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $value = (Get-Content -LiteralPath $path -Raw).Trim().ToLowerInvariant()
        if ($value -in @('elastic', 'fibratus')) {
            Write-Log "backend marker selects $value"
            return $value
        }
    }
    if (Get-FibratusMsi) { return 'fibratus' }
    if ((Test-Path -LiteralPath (Join-Path $Config.ShareDir 'enroll.cfg')) -or
        (Test-Path -LiteralPath (Join-Path $Config.OemDir 'enroll.cfg'))) {
        return 'elastic'
    }
    throw 'no EDR backend selected: pass -Backend, stage edr-backend, or provide a Fibratus MSI / enroll.cfg'
}

function Remove-ElasticBackend {
    # Elastic Endpoint refuses ordinary service stop/disable once its Agent is
    # disabled; use the supported uninstaller so the driver and service are
    # actually removed before Fibratus takes over the box.
    $agentExe = 'C:\Program Files\Elastic\Agent\elastic-agent.exe'
    $hasAgent = Test-Path -LiteralPath $agentExe
    $hasSvc = [bool](Get-Service -Name 'ElasticEndpoint', 'Elastic Agent' -ErrorAction SilentlyContinue)
    if ($hasAgent -and $hasSvc) {
        Write-Log 'uninstalling Elastic Agent/Endpoint before enabling Fibratus'
        & $agentExe uninstall -f --skip-fleet-audit 2>&1 |
            ForEach-Object { Write-Log "elastic-uninstall: $_" }
        if ($LASTEXITCODE -ne 0) {
            Write-Log "elastic-agent uninstall exited $LASTEXITCODE; falling back to service disable" 'WARN'
        }
        else {
            Write-Log 'Elastic Agent/Endpoint uninstalled'
        }
    }
    foreach ($name in @('ElasticEndpoint', 'Elastic Agent')) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        try {
            if ($svc.Status -ne 'Stopped') {
                Stop-Service -Name $name -Force -ErrorAction Stop
                (Get-Service -Name $name).WaitForStatus('Stopped', '00:00:30')
            }
            Set-Service -Name $name -StartupType Disabled -ErrorAction Stop
            Write-Log "stopped and disabled leftover $name"
        }
        catch { Write-Log "could not disable $name : $($_.Exception.Message)" 'WARN' }
    }
}

function Enable-ElasticServices {
    foreach ($name in @('ElasticEndpoint', 'Elastic Agent')) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        try {
            Set-Service -Name $name -StartupType Automatic -ErrorAction Stop
            if ($svc.Status -ne 'Running') { Start-Service -Name $name -ErrorAction Stop }
            Write-Log "enabled $name"
        }
        catch { Write-Log "could not enable $name : $($_.Exception.Message)" 'WARN' }
    }
}

function Disable-FibratusService {
    $svc = Get-Service -Name 'Fibratus' -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    try {
        if ($svc.Status -ne 'Stopped') { Stop-Service -Name 'Fibratus' -Force -ErrorAction Stop }
        Set-Service -Name 'Fibratus' -StartupType Disabled -ErrorAction Stop
        Write-Log 'stopped and disabled Fibratus service'
    }
    catch { Write-Log "could not disable Fibratus service: $($_.Exception.Message)" 'WARN' }
}

function Install-FibratusBackend {
    $msi = Get-FibratusMsi
    if (-not $msi) { throw 'Fibratus MSI not found in the share or C:\OEM' }
    $config = Resolve-Asset 'fibratus.yml'
    Remove-ElasticBackend

    $localMsi = 'C:\OEM\fibratus.msi'
    Write-Log "installing Fibratus from $msi (local copy $localMsi)"
    Copy-Item -LiteralPath $msi -Destination $localMsi -Force
    $msiLog = 'C:\OEM\fibratus-msi.log'
    $proc = Start-Process -FilePath 'msiexec.exe' -Wait -PassThru -ArgumentList @(
        '/i', "`"$localMsi`"", '/qn', '/norestart', '/L*v', "`"$msiLog`""
    )
    if ($proc.ExitCode -notin @(0, 3010)) {
        throw "msiexec failed with exit code $($proc.ExitCode); see $msiLog"
    }

    $svc = $null
    for ($i = 0; $i -lt 30 -and -not $svc; $i++) {
        $svc = Get-Service -Name 'Fibratus' -ErrorAction SilentlyContinue
        if (-not $svc) { Start-Sleep -Seconds 1 }
    }
    if (-not $svc) { throw 'Fibratus service was not registered by the MSI' }

    $exe = Join-Path ${env:ProgramFiles} 'Fibratus\Bin\fibratus.exe'
    if (-not (Test-Path -LiteralPath $exe)) { throw "Fibratus binary missing at $exe" }

    if ($svc.Status -ne 'Stopped') {
        try {
            Stop-Service -Name 'Fibratus' -Force -ErrorAction Stop
            $svc.WaitForStatus('Stopped', '00:00:30')
        }
        catch { Write-Log "Fibratus stop before config update: $($_.Exception.Message)" 'WARN' }
    }
    $configDir = Join-Path ${env:ProgramFiles} 'Fibratus\Config'
    New-Item -ItemType Directory -Path $configDir -Force | Out-Null
    Copy-Item -LiteralPath $config -Destination (Join-Path $configDir 'fibratus.yml') -Force
    Write-Log "copied Fibratus config from $config"

    Set-Service -Name 'Fibratus' -StartupType Automatic -ErrorAction Stop
    Start-Service -Name 'Fibratus' -ErrorAction Stop
    $svc = Get-Service -Name 'Fibratus'
    $svc.WaitForStatus('Running', '00:00:30')
    $svc.Refresh()
    Write-Log "Fibratus service: $($svc.Status)"
    if ($svc.Status -ne 'Running') { throw 'Fibratus service did not reach Running state' }
}

function Read-EnrollCfg {
    $path = Resolve-Asset 'enroll.cfg'
    Write-Log "reading enrollment config from $path"
    $cfg = @{}
    foreach ($line in Get-Content -LiteralPath $path) {
        if ($line -match '^\s*#') { continue }
        if ($line -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$') {
            $cfg[$Matches[1]] = $Matches[2]
        }
    }
    foreach ($required in 'FLEET_URL', 'ENROLL_TOKEN', 'CA_FINGERPRINT') {
        if (-not $cfg[$required]) { throw "enroll.cfg is missing $required" }
    }
    $cfg
}

Write-Log 'EDR box provisioning starting'
$resolvedBackend = Resolve-Backend -Requested $Backend
Write-Log "selected EDR backend: $resolvedBackend"

# ---------------------------------------------------------------- disk ----
foreach ($dir in $Config.WhiskersDir, 'C:\Elastic') {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

# ------------------------------------------------------------- defender ----
# Two AV engines fight over the same samples and Defender blocks detection
# artifacts before the EDR backend can record them. A detection lab keeps one.
# Tamper protection can silently override DisableRealtimeMonitoring, so add
# explicit exclusions for the sensor and EDR install paths as well; without
# them Defender quarantines Whiskers.exe when Fibratus starts it.
foreach ($path in @($Config.WhiskersDir, 'C:\Program Files\Fibratus', $Config.OemDir, $Config.ShareDir, "$($Config.ShareDir)\Whiskers.exe")) {
    try {
        Add-MpPreference -ExclusionPath $path -ErrorAction Stop
        Write-Log "Defender exclusion path: $path"
    }
    catch {
        Write-Log "could not add Defender exclusion path $path : $($_.Exception.Message)" 'WARN'
    }
}
foreach ($proc in @('Whiskers.exe', 'fibratus.exe')) {
    try {
        Add-MpPreference -ExclusionProcess $proc -ErrorAction Stop
        Write-Log "Defender exclusion process: $proc"
    }
    catch {
        Write-Log "could not add Defender exclusion process $proc : $($_.Exception.Message)" 'WARN'
    }
}
try {
    Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $rtp = if ($mp) { $mp.RealTimeProtectionEnabled } else { 'unknown' }
    Write-Log "requested Defender real-time disable (RealTimeProtectionEnabled=$rtp)"
}
catch {
    Write-Log "could not disable Defender real-time protection: $($_.Exception.Message)" 'WARN'
}

# ----------------------------------------------------------------- ssh ----
try {
    $sshScript = Resolve-Asset 'configure-ssh.ps1'
    $sshKeys = Resolve-Asset 'ssh_authorized_keys'
    $sshArgs = @{ AuthorizedKeysFile = $sshKeys }
    try { $sshArgs.ConfigSource = Resolve-Asset 'sshd_config' } catch { }
    & $sshScript @sshArgs
}
catch {
    Write-Log "SSH setup failed: $($_.Exception.Message)" 'WARN'
}

# --------------------------------------------------------------- agent ----
if ($resolvedBackend -eq 'elastic') {
    Disable-FibratusService
    $cfg = Read-EnrollCfg
    Write-Log "enrolling Elastic Agent with Fleet at $($cfg['FLEET_URL'])"

    $agentExe = 'C:\Program Files\Elastic\Agent\elastic-agent.exe'
    # Keep the CA on the guest's local disk so the service does not depend on
    # the \\host.lan SMB share being ready at boot.
    $caLocal = Join-Path $Config.OemDir 'ca.crt'
    Copy-Item -LiteralPath (Resolve-Asset 'ca.crt') -Destination $caLocal -Force

    if (-not (Test-Path -LiteralPath $agentExe)) {
        $zip = Get-ChildItem -Path $Config.ShareDir, $Config.OemDir -Filter 'elastic-agent-*-windows-x86_64.zip' -File -ErrorAction SilentlyContinue |
            Select-Object -First 1 -ExpandProperty FullName
        if (-not $zip) { throw 'elastic-agent zip not found in the share or C:\OEM' }
        $inner = if (Test-Path -LiteralPath $Config.AgentDir) {
            Get-ChildItem -LiteralPath $Config.AgentDir -Directory |
                Where-Object { Test-Path (Join-Path $_.FullName 'elastic-agent.exe') } |
                Select-Object -First 1
        }
        if (-not $inner) {
            Write-Log "expanding $zip"
            Remove-Item -LiteralPath $Config.AgentDir -Recurse -Force -ErrorAction SilentlyContinue
            Expand-Archive -LiteralPath $zip -DestinationPath $Config.AgentDir -Force
            $inner = Get-ChildItem -LiteralPath $Config.AgentDir -Directory |
                Where-Object { Test-Path (Join-Path $_.FullName 'elastic-agent.exe') } |
                Select-Object -First 1
        }
        if (-not $inner) { throw 'elastic-agent.exe not found in the staged archive' }

        Push-Location $inner.FullName
        try {
            $res = Invoke-Native {
                & .\elastic-agent.exe install --force --non-interactive `
                    --url=$($cfg['FLEET_URL']) `
                    --enrollment-token=$($cfg['ENROLL_TOKEN']) `
                    --certificate-authorities=$caLocal
            }
            $res.Output | ForEach-Object { Write-Log "agent: $_" }
            if ($res.ExitCode -ne 0) {
                if (Test-Path -LiteralPath $agentExe) {
                    Write-Log "elastic-agent install exited $($res.ExitCode); continuing to enrollment check" 'WARN'
                }
                else { throw "elastic-agent install exited $($res.ExitCode)" }
            }
        }
        finally { Pop-Location }

        Start-Sleep -Seconds 20
    }
    else {
        Write-Log 'Elastic Agent already installed; checking Fleet enrollment'
        Enable-ElasticServices
    }

    # The installer's enrollment step can finish after `install` exits, and it
    # reports success even when the enrollment itself failed. Re-enroll when
    # the agent is not enrolled or still points at an old Fleet URL (for
    # example after the lab moved off host.containers.internal).
    $statusRes = Invoke-Native { & $agentExe status }
    $status = ($statusRes.Output | Out-String)
    Write-Log "checking Fleet enrollment state (status exit $($statusRes.ExitCode))"
    if ($statusRes.ExitCode -ne 0) {
        Write-Log 'agent status probe failed right after install; will rely on service state' 'WARN'
    }
    $inspectRes = Invoke-Native { & $agentExe inspect }
    $inspect = ($inspectRes.Output | Out-String)
    $needsEnroll = $false
    if ($status -match 'Not enrolled') {
        Write-Log 'agent is not enrolled'
        $needsEnroll = $true
    }
    elseif ($inspect -notmatch [regex]::Escape($cfg['FLEET_URL'])) {
        Write-Log "agent Fleet hosts do not include $($cfg['FLEET_URL'])"
        $needsEnroll = $true
    }
    if ($needsEnroll) {
        Write-Log "enrolling Elastic Agent with Fleet at $($cfg['FLEET_URL'])"
        $enrollRes = Invoke-Native {
            & $agentExe enroll --force `
                --url=$($cfg['FLEET_URL']) `
                --enrollment-token=$($cfg['ENROLL_TOKEN']) `
                --certificate-authorities=$caLocal
        }
        $enrollRes.Output | ForEach-Object { Write-Log "enroll: $_" }
        Write-Log "elastic-agent enroll exited $($enrollRes.ExitCode)"
        Start-Sleep -Seconds 20
        Write-Log 'enrollment re-check complete'
    }

    $service = Get-Service -Name 'Elastic Agent' -ErrorAction SilentlyContinue
    if ($service) { Write-Log "Elastic Agent service: $($service.Status)" }
    else { Write-Log 'Elastic Agent service is missing after install' 'ERROR' }
}
else {
    Install-FibratusBackend
}

# ------------------------------------------------------------ whiskers ----
# The binary is the running sensor on re-provisioning runs; Windows refuses to
# overwrite an executing image, so stop it and wait until the image lock is
# released before refreshing the copy.
Get-Process Whiskers -ErrorAction SilentlyContinue | Stop-Process -Force
for ($i = 0; $i -lt 60; $i++) {
    if (-not (Get-Process Whiskers -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 500
}
$whiskersCopied = $false
for ($i = 0; $i -lt 30; $i++) {
    try {
        Copy-Item -LiteralPath (Resolve-Asset 'Whiskers.exe') -Destination $Config.Whiskers -Force -ErrorAction Stop
        $whiskersCopied = $true
        break
    }
    catch {
        if ($i -eq 29) { throw }
        Start-Sleep -Milliseconds 500
    }
}
if (-not $whiskersCopied) { throw 'failed to replace Whiskers.exe' }

# Windows auto-denies the "allow this app through the firewall" prompt and
# records a *block* rule, which outranks any allow rule we add afterwards.
# Turn the prompt off, then make Whiskers explicitly allowed by port and by
# program so a first run never creates a block rule.
foreach ($profile in 'Domain', 'Private', 'Public') {
    try { Set-NetFirewallProfile -Profile $profile -NotifyOnListen False -ErrorAction Stop } catch { }
}
foreach ($name in 'LitterBox-Whiskers-TCP', 'LitterBox-Whiskers-Program') {
    if (-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
        if ($name -eq 'LitterBox-Whiskers-TCP') {
            New-NetFirewallRule -Name $name -DisplayName 'LitterBox Whiskers agent (port)' `
                -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 8080 -Profile Any | Out-Null
        }
        else {
            New-NetFirewallRule -Name $name -DisplayName 'LitterBox Whiskers agent (program)' `
                -Enabled True -Direction Inbound -Protocol TCP -Action Allow `
                -Program $Config.Whiskers -Profile Any | Out-Null
        }
        Write-Log "created firewall rule $name"
    }
    else {
        Enable-NetFirewallRule -Name $name | Out-Null
    }
}

try {
    # --install registers an ONLOGON task for the auto-logged-in sandbox
    # account; run the task right away so the sensor is live before the next
    # logon (schtasks launches it in the interactive session, unlike
    # Start-Process from a service/SSH context).
    & $Config.Whiskers --install 2>&1 | ForEach-Object { Write-Log "whiskers: $_" }
    if (-not (Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue)) {
        & schtasks /run /tn Whiskers 2>&1 | ForEach-Object { Write-Log "whiskers: $_" }
        Start-Sleep -Seconds 3
    }
    else {
        Write-Log 'Whiskers already listening on 8080; not starting another instance'
    }
}
catch {
    Write-Log "Whiskers setup failed: $($_.Exception.Message)" 'ERROR'
}

# Belt and braces: drop any block rule a previous run's prompt may have left.
Start-Sleep -Seconds 3
foreach ($store in 'PersistentStore', 'ActiveStore') {
    Get-NetFirewallRule -PolicyStore $store -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match 'whiskers' -and $_.Action -eq 'Block' } |
        ForEach-Object {
            Write-Log "removing auto-block rule $($_.DisplayName) from $store"
            Remove-NetFirewallRule -Name $_.Name -PolicyStore $store -ErrorAction SilentlyContinue
        }
}

# Elastic Defend installs a kernel driver and endpoint service; restarting the
# agent service after install applies the endpoint component from the policy.
if ($resolvedBackend -eq 'elastic') {
    Start-Sleep -Seconds 10
    try {
        Restart-Service -Name 'Elastic Agent' -ErrorAction Stop
        Write-Log 'Elastic Agent restarted to apply the Defend policy'
    }
    catch { Write-Log "agent restart failed: $($_.Exception.Message)" 'WARN' }
}

Write-Log 'EDR box provisioning complete'

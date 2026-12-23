#Requires -RunAsAdministrator

# LitterBox Malware Analysis Platform - Automated Setup
# Automated installation and configuration script for LitterBox isolated malware analysis environment

# Configuration
$Script:Config = @{
    InstallDir          = "C:\LitterBox"
    RepoUrl            = "https://github.com/BlackSnufkin/LitterBox.git"
    # The Linux host exports VM/share as \\host.lan\Data (dockur
    # /data volume). run.sh mirrors the local working tree there, so the VM
    # installs exactly the checkout under test; falls back to GitHub.
    SharedRepo         = "\\host.lan\Data\LitterBox"
    DebloatRepoUrl     = "https://github.com/W4RH4WK/Debloat-Windows-10.git"
    DebloatPath        = "C:\Debloat-Windows-10"
    WebPort            = 1337
    MCPPort            = 8080
    LogFile            = "$env:TEMP\LitterBox-Setup.log"
    # Files staged from VM/oem. configure-ssh.ps1 needs the host's
    # public key and sshd_config, both copied into C:\OEM by dockurr.
    OemDir             = "C:\OEM"
    SshLog             = "C:\LitterBox\ssh-setup.log"
}

# Logging functions
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogEntry = "[$Timestamp] [$Level] $Message"
    Add-Content -Path $Script:Config.LogFile -Value $LogEntry

    switch ($Level) {
        "SUCCESS" { Write-Host "[+] $Message" -ForegroundColor Green }
        "WARNING" { Write-Host "[!] $Message" -ForegroundColor Yellow }
        "ERROR"   { Write-Host "[-] $Message" -ForegroundColor Red }
        default   { Write-Host "[*] $Message" -ForegroundColor Cyan }
    }
}

function Test-Administrator {
    $CurrentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object Security.Principal.WindowsPrincipal($CurrentUser)
    return $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Initialize-Environment {
    Write-Log "Initializing LitterBox setup environment" "SUCCESS"

    if (-not (Test-Administrator)) {
        Write-Log "Script must be run as Administrator" "ERROR"
        exit 1
    }

    # Set execution policy
    try {
        Set-ExecutionPolicy Bypass -Scope Process -Force -ErrorAction Stop
        Write-Log "Execution policy configured"
    }
    catch {
        Write-Log "Failed to set execution policy: $($_.Exception.Message)" "ERROR"
        exit 1
    }

    # Create installation directory
    if (-not (Test-Path $Script:Config.InstallDir)) {
        New-Item -ItemType Directory -Path $Script:Config.InstallDir -Force | Out-Null
        Write-Log "Created installation directory: $($Script:Config.InstallDir)"
    }
}

function Set-DefenderExclusions {
    Write-Log "Configuring Windows Defender exclusions"

    try {
        Add-MpPreference -ExclusionPath $Script:Config.InstallDir -ErrorAction Stop
        # RedEdr hard-codes C:\RedEdr (junction to the scanner dir) and is
        # deleted on sight by Defender otherwise.
        Add-MpPreference -ExclusionPath 'C:\RedEdr' -ErrorAction SilentlyContinue
        Write-Log "Windows Defender exclusions applied for: $($Script:Config.InstallDir) and C:\RedEdr" "SUCCESS"

        Set-MpPreference -SubmitSamplesConsent 2 -ErrorAction SilentlyContinue
        Set-MpPreference -MAPSReporting 0 -ErrorAction SilentlyContinue
        Write-Log "Windows Defender sample submission disabled" "SUCCESS"
    }
    catch {
        Write-Log "Failed to configure Defender exclusions: $($_.Exception.Message)" "WARNING"
        Write-Log "Malware samples may be quarantined during analysis" "WARNING"
    }
}

function Install-Prerequisites {
    Write-Log "Installing system prerequisites"

    # Install .NET Framework 3.5
    Write-Log "Installing .NET Framework 3.5..."
    try {
        dism /online /enable-feature /featurename:NetFx3 /all /norestart /quiet 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Log ".NET Framework 3.5 installed successfully" "SUCCESS"
        }
        else {
            Write-Log ".NET Framework 3.5 installation failed (Exit code: $LASTEXITCODE)" "WARNING"
        }
    }
    catch {
        Write-Log "Error installing .NET Framework 3.5: $($_.Exception.Message)" "WARNING"
    }
}

function Install-Chocolatey {
    Write-Log "Installing Chocolatey package manager"

    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
        Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1')) 2>&1 | Out-Null

        # Refresh environment variables
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")

        Write-Log "Chocolatey installed successfully" "SUCCESS"
    }
    catch {
        Write-Log "Failed to install Chocolatey: $($_.Exception.Message)" "ERROR"
        throw
    }
}

function Install-Dependencies {
    Write-Log "Installing core dependencies via Chocolatey"

    # Install core packages. Python is pinned to 3.12 because requirements.txt
    # pins wheels (psutil 6.1.0 and friends) that have no builds for newer
    # interpreters, and the VM has no MSVC toolchain to fall back on.
    Write-Log "Installing Python, Git, and dependencies..."
    choco install -y python312 git 7zip vcredist-all --no-progress 2>&1 | Out-Null

    Write-Log "Installing .NET and runtime redistributables..."
    choco install dotnetfx -y --no-progress --ignore-package-exit-codes --force 2>&1 | Out-Null

    # Wait for installations
    Start-Sleep -Seconds 30

    # Refresh PATH
    $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
    Write-Log "Dependencies installation completed" "SUCCESS"
}

function Install-DebugTools {
    # Payload debugging toolbox. Debugging Tools for Windows ships cdb/kd
    # (scriptable over SSH), the rest are interactive GUI tools for the VNC
    # console. Symbols are pre-cached in C:\symbols because dbghelp's symsrv
    # cannot resolve the symbol server over WinHTTP on this guest.
    Write-Log "Installing debug tooling (Sysinternals, WinDbg, x64dbg, System Informer, dnSpy, API Monitor)"

    # .NET Framework 4.x TLS 1.2 defaults; without them the Sysinternals
    # package download aborts with "the underlying connection was closed".
    foreach ($key in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319') {
        foreach ($value in 'SchUseStrongCrypto', 'SystemDefaultTlsVersions') {
            New-ItemProperty -Path $key -Name $value -PropertyType DWord -Value 1 -Force | Out-Null
        }
    }

    $packages = @(
        'sysinternals',
        'windows-sdk-10-version-2004-windbg',
        'x64dbg.portable',
        'systeminformer',
        'dnspy'
    )
    choco install -y --no-progress @packages 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Log "Debug tooling install exited $LASTEXITCODE; check choco log" "WARNING"
    }

    # API Monitor's choco package pulls from rohitab.com with a short timeout;
    # fetch the archive directly and unpack it with tar.exe.
    $apiMonitorDir = 'C:\Tools\apimonitor'
    $apiMonitorExe = Join-Path $apiMonitorDir 'API Monitor (rohitab.com)\apimonitor-x64.exe'
    if (-not (Test-Path -LiteralPath $apiMonitorExe)) {
        try {
            New-Item -ItemType Directory -Path 'C:\Tools' -Force | Out-Null
            $zip = 'C:\Tools\apimonitor.zip'
            # The rohitab download endpoint redirects through an older HTTP
            # server that drops connections; the final archive URL is stable.
            & curl.exe -fsSL -m 300 -o $zip 'http://www.rohitab.com/site/files/downloads/2013/03/api-monitor-v2r13-x86-x64.zip'
            if ($LASTEXITCODE -ne 0) { throw "curl exited $LASTEXITCODE" }
            New-Item -ItemType Directory -Path $apiMonitorDir -Force | Out-Null
            & tar.exe -xf $zip -C $apiMonitorDir
            if ($LASTEXITCODE -ne 0) { throw "tar exited $LASTEXITCODE" }
            Write-Log "API Monitor unpacked into $apiMonitorDir" "SUCCESS"
        }
        catch {
            Write-Log "API Monitor install failed: $($_.Exception.Message)" "WARNING"
        }
    }

    $symbols = 'srv*C:\symbols*https://msdl.microsoft.com/download/symbols'
    [Environment]::SetEnvironmentVariable('_NT_SYMBOL_PATH', $symbols, 'Machine')
    New-Item -ItemType Directory -Path 'C:\symbols' -Force | Out-Null

    # Expose every debugger/CLI helper on the machine PATH so an agent or
    # analyst over SSH can invoke them directly (cdb, procdump, sigcheck,
    # strings, handle, x64dbg, dnSpy.Console, SystemInformer, API Monitor).
    $toolDirs = @(
        'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64',
        'C:\ProgramData\chocolatey\lib\sysinternals\tools',
        'C:\ProgramData\chocolatey\lib\x64dbg.portable\tools\release\x64',
        'C:\ProgramData\chocolatey\lib\x64dbg.portable\tools\release\x32',
        'C:\ProgramData\chocolatey\lib\dnspy\tools',
        'C:\Program Files\SystemInformer',
        (Join-Path $apiMonitorDir 'API Monitor (rohitab.com)'),
        'C:\Tools'
    )
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $pathEntries = @($machinePath -split ';' | ForEach-Object { $_.Trim().TrimEnd('\').ToLowerInvariant() } | Where-Object { $_ })
    $pathUpdated = $false
    foreach ($dir in $toolDirs) {
        $norm = $dir.TrimEnd('\').ToLowerInvariant()
        if ((Test-Path -LiteralPath $dir) -and ($norm -notin $pathEntries)) {
            $machinePath = "$machinePath;$dir"
            $pathEntries += $norm
            $pathUpdated = $true
            Write-Log "Added $dir to the machine PATH"
        }
    }
    if ($pathUpdated) {
        [Environment]::SetEnvironmentVariable('Path', $machinePath, 'Machine')
    }
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')

    # Sanity-check the command-line tools agents rely on and report any gaps.
    foreach ($tool in @('cdb.exe', 'procdump.exe', 'sigcheck.exe', 'strings.exe', 'handle.exe', 'x64dbg.exe', 'dnSpy.Console.exe', 'SystemInformer.exe', 'apimonitor-x64.exe')) {
        $found = Get-Command $tool -ErrorAction SilentlyContinue
        if ($found) { Write-Log "debug tool ready: $tool -> $($found.Source)" }
        else { Write-Log "debug tool missing on PATH: $tool" "WARNING" }
    }

    # symsrv's own HTTP path fails on this guest, so seed the cache with curl.
    $fetchScript = Join-Path $Script:Config.OemDir 'fetch-symbols.ps1'
    if (Test-Path -LiteralPath $fetchScript) {
        New-Item -ItemType Directory -Path 'C:\Tools' -Force | Out-Null
        Copy-Item -LiteralPath $fetchScript -Destination 'C:\Tools\fetch-symbols.ps1' -Force
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Tools\fetch-symbols.ps1' -LogPath "$($Script:Config.InstallDir)\symbols.log"
        if ($LASTEXITCODE -ne 0) {
            Write-Log "Some symbols were not cached; rerun C:\Tools\fetch-symbols.ps1" "WARNING"
        }
    }
    Write-Log "Debug tooling ready (_NT_SYMBOL_PATH=$symbols)" "SUCCESS"
}

function Clone-DebloatRepo {
    Write-Log "Cloning W4RH4WK Debloat-Windows-10 repository"

    # Remove existing repo if present
    if (Test-Path $Script:Config.DebloatPath) {
        Remove-Item $Script:Config.DebloatPath -Recurse -Force
        Write-Log "Removed existing debloat repository"
    }

    Set-Location C:\
    try {
        git clone $Script:Config.DebloatRepoUrl 2>&1 | Out-Null
        Write-Log "Debloat repository cloned successfully" "SUCCESS"
        return $Script:Config.DebloatPath
    }
    catch {
        Write-Log "Failed to clone debloat repository: $($_.Exception.Message)" "ERROR"
        throw
    }
}

function Run-DebloatScripts {
    param([string]$RepoPath, [int]$Round)

    Write-Log "Running debloat scripts - Round $Round"

    $ScriptsPath = "$RepoPath\scripts"
    Set-Location $ScriptsPath

    # Unblock all PowerShell scripts
    Get-ChildItem -Recurse *.ps*1 | Unblock-File
    Write-Log "PowerShell scripts unblocked"

    $Scripts = @(
        "block-telemetry.ps1",
        "disable-services.ps1",
        "fix-privacy-settings.ps1",
        "optimize-user-interface.ps1",
        "remove-default-apps.ps1"
        #"remove-onedrive.ps1"
    )

    foreach ($Script in $Scripts) {
        if (Test-Path $Script) {
            Write-Log "Executing $Script..."
            try {
                Start-Process -FilePath "powershell" -ArgumentList "-ExecutionPolicy", "Bypass", "-File", ".\$Script" -Wait -WindowStyle Hidden | Out-Null
                Write-Log "$Script completed successfully" "SUCCESS"
            }
            catch {
                Write-Log "Error in $Script`: $($_.Exception.Message)" "WARNING"
            }
        }
        else {
            Write-Log "$Script not found" "WARNING"
        }
    }

    Write-Log "Debloat round $Round completed" "SUCCESS"
}

function Prep-SandBox {
    $RepoPath = Clone-DebloatRepo

    # Round 1
    Run-DebloatScripts -RepoPath $RepoPath -Round 1

    Write-Log "Waiting 10 seconds before Round 2..."
    Start-Sleep -Seconds 10

    # Round 2
    Run-DebloatScripts -RepoPath $RepoPath -Round 2

    Write-Log "Windows debloating completed!" "SUCCESS"
    Write-Log "Reboot required to complete all changes" "WARNING"

    # Cleanup - Remove debloat repository
    Write-Log "Cleaning up debloat repository..."
    Set-Location C:\
    Start-Sleep -Seconds 5
    try {
        Remove-Item $RepoPath -Recurse -Force -ErrorAction Stop
        Write-Log "Debloat repository removed successfully" "SUCCESS"
    }
    catch {
        Write-Log "Repository cleanup will be attempted after reboot" "WARNING"
        # Schedule cleanup for next boot
        $CleanupScript = "Remove-Item '$RepoPath' -Recurse -Force -ErrorAction SilentlyContinue"
        New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' -Name 'LitterBoxCleanup' -Value "powershell -Command `"$CleanupScript`"" -PropertyType String -Force | Out-Null
    }
}

function Install-LitterBox {
    Write-Log "Installing LitterBox repository"

    # Prefer the host working tree (run.sh mirrors it into the SMB share) so
    # the VM tests the checkout under development, including the full RedEdr
    # distribution. Fall back to upstream when the share is absent.
    Set-Location C:\
    if (Test-Path $Script:Config.SharedRepo) {
        Write-Log "Installing LitterBox from host share: $($Script:Config.SharedRepo)"
        if (Test-Path $Script:Config.InstallDir) {
            Remove-Item $Script:Config.InstallDir -Recurse -Force -ErrorAction Stop
        }
        New-Item -ItemType Directory -Path $Script:Config.InstallDir -Force | Out-Null
        robocopy $Script:Config.SharedRepo $Script:Config.InstallDir /E /COPY:DAT /R:2 /W:2 /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) {
            Write-Log "robocopy failed with exit code $LASTEXITCODE" "ERROR"
            throw "Failed to copy LitterBox from $($Script:Config.SharedRepo)"
        }
        Write-Log "LitterBox copied from host share" "SUCCESS"
    }
    else {
        Write-Log "Cloning LitterBox repository..."
        try {
            git clone $Script:Config.RepoUrl $Script:Config.InstallDir 2>&1 | Out-Null
            Write-Log "LitterBox repository cloned successfully" "SUCCESS"
        }
        catch {
            Write-Log "Failed to clone LitterBox repository: $($_.Exception.Message)" "ERROR"
            throw
        }
    }

    Set-Location $Script:Config.InstallDir

    # Create virtual environment
    Write-Log "Creating Python virtual environment..."
    try {
        python -m venv venv 2>&1 | Out-Null
        Write-Log "Python virtual environment created" "SUCCESS"
    }
    catch {
        Write-Log "Failed to create virtual environment: $($_.Exception.Message)" "ERROR"
        throw
    }

    # Install Python dependencies
    Write-Log "Installing Python dependencies..."
    try {
        & ".\venv\Scripts\Activate.ps1"
        .\venv\Scripts\pip.exe install --upgrade pip --quiet 2>&1 | Out-Null
        .\venv\Scripts\pip.exe install -r requirements.txt --quiet 2>&1 | Out-Null
        Write-Log "Python dependencies installed successfully" "SUCCESS"
    }
    catch {
        Write-Log "Failed to install Python dependencies: $($_.Exception.Message)" "ERROR"
        throw
    }
}

function Install-RedEdrRuntime {
    # RedEdr hard-codes C:\RedEdr for the PPL service, ELAM/kernel drivers,
    # injected DLL, web assets and C:\RedEdr\Data. Point it at the scanner
    # directory instead of duplicating the binaries.
    $target = Join-Path $Script:Config.InstallDir 'Scanners\RedEdr'
    $link = 'C:\RedEdr'
    if (-not (Test-Path $target)) {
        Write-Log "RedEdr scanner directory not found: $target" "WARNING"
        return
    }
    if (Test-Path $link) {
        $item = Get-Item $link -Force
        $isReparse = [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
        if (-not $isReparse) {
            Write-Log "C:\RedEdr already exists as a directory; leaving it untouched" "WARNING"
            return
        }
        & cmd /c rmdir $link | Out-Null
    }
    New-Item -ItemType Junction -Path $link -Target $target | Out-Null
    Write-Log "Linked $link -> $target" "SUCCESS"

    # Trust both RedEdr test certificates: RedEdrDriver.cer covers the
    # upstream-signed ELAM driver and PPL service; RedEdrDriverPatched.cer
    # covers the FORCE_INTEGRITY-patched kernel driver.
    foreach ($certName in @('RedEdrDriver.cer', 'RedEdrDriverPatched.cer')) {
        $cert = Join-Path $target $certName
        if (-not (Test-Path $cert)) {
            Write-Log "$certName not found at $cert" "WARNING"
            continue
        }
        try {
            Import-Certificate -FilePath $cert -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
            Import-Certificate -FilePath $cert -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
            Write-Log "Imported $certName into Root and TrustedPublisher" "SUCCESS"
        }
        catch {
            Write-Log "Failed to import $certName`: $($_.Exception.Message)" "WARNING"
        }
    }
}

function Enable-RedEdrTestSigning {
    # --etwti/--kernel load self-signed kernel components. Without
    # test-signing (and with Secure Boot on) RedEdr aborts before its ETW
    # reader starts, so LitterBox would never see the readiness marker.
    Write-Log "Enabling Windows test-signing for RedEdr kernel components"
    & bcdedit /set testsigning on | Out-Null
    & bcdedit /set "{bootmgr}" testsigning on | Out-Null
    & bcdedit /set "{current}" testsigning on | Out-Null
    & bcdedit /set hypervisorlaunchtype off | Out-Null

    $bcd = (& bcdedit /enum "{current}" 2>&1 | Out-String)
    if ($bcd -match 'testsigning\s+Yes') {
        Write-Log "Test-signing is enabled (active after reboot)" "SUCCESS"
    }
    else {
        Write-Log "Could not confirm test-signing in bcdedit output" "WARNING"
    }

    try {
        if (Confirm-SecureBootUEFI -ErrorAction Stop) {
            Write-Log "Secure Boot is ON: disable it in the VM firmware or RedEdr kernel modes will fail" "WARNING"
        }
    }
    catch {
        # Legacy BIOS or cmdlet unavailable: nothing to check.
    }
}

function Restart-ForTestSigning {
    Write-Log "Rebooting in 20 seconds to activate test-signing; LitterBox auto-starts afterwards" "SUCCESS"
    & shutdown.exe /r /t 20 /c "Activating RedEdr test-signing for ETW-TI/kernel modes" | Out-Null
}

function Configure-Firewall {
    Write-Log "Configuring Windows Firewall rules"
    try {
        New-NetFirewallRule -DisplayName "LitterBox Web" -Direction Inbound -Protocol TCP -LocalPort $Script:Config.WebPort -Action Allow -ErrorAction Stop | Out-Null
        New-NetFirewallRule -DisplayName "LitterBox MCP" -Direction Inbound -Protocol TCP -LocalPort $Script:Config.MCPPort -Action Allow -ErrorAction Stop | Out-Null
        Write-Log "Firewall rules configured for ports $($Script:Config.WebPort) and $($Script:Config.MCPPort)" "SUCCESS"
    }
    catch {
        Write-Log "Failed to configure firewall rules: $($_.Exception.Message)" "WARNING"
    }
}

function Configure-SSH {
    Write-Log "Enabling OpenSSH server with public-key authentication"

    $setupScript = Join-Path $Script:Config.OemDir 'configure-ssh.ps1'
    $keys = Join-Path $Script:Config.OemDir 'ssh_authorized_keys'
    $config = Join-Path $Script:Config.OemDir 'sshd_config'
    foreach ($required in @($setupScript, $keys)) {
        if (-not (Test-Path -LiteralPath $required)) {
            Write-Log "SSH bootstrap file missing: $required (skipping)" "WARNING"
            return
        }
    }

    $setupArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $setupScript,
        '-AuthorizedKeysFile', $keys, '-LogPath', $Script:Config.SshLog)
    if (Test-Path -LiteralPath $config) {
        $setupArgs += @('-ConfigSource', $config)
    }

    & powershell.exe @setupArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Log "configure-ssh.ps1 failed with exit code $LASTEXITCODE; see $($Script:Config.SshLog)" "ERROR"
        return
    }
    Write-Log "OpenSSH configured; the host signs in with its litterbox-vm key" "SUCCESS"
}

function Create-StartupFiles {
    Write-Log "Creating startup scripts and shortcuts"

    # Create startup batch file
    $StartupScript = @"
@echo off
echo Starting LitterBox Malware Analysis Platform...
cd $($Script:Config.InstallDir)
call .\venv\Scripts\activate.bat
python litterbox.py --debug --ip 0.0.0.0
"@

    try {
        $StartupScript | Out-File -FilePath "$($Script:Config.InstallDir)\litterox.bat" -Encoding ASCII
        Write-Log "Startup script created successfully"
    }
    catch {
        Write-Log "Failed to create startup script: $($_.Exception.Message)" "ERROR"
        throw
    }

    # Create desktop shortcut
    Write-Log "Creating desktop shortcut..."
    try {
        $WshShell = New-Object -comObject WScript.Shell
        $Shortcut = $WshShell.CreateShortcut("C:\Users\Public\Desktop\LitterBox.lnk")
        $Shortcut.TargetPath = "$($Script:Config.InstallDir)\litterox.bat"
        $Shortcut.WorkingDirectory = $Script:Config.InstallDir
        $Shortcut.IconLocation = "$($Script:Config.InstallDir)\app\static\favicon.ico"
        $Shortcut.Description = "LitterBox Malware Analysis Platform"
        $Shortcut.Save()

        # Set shortcut to run as administrator
        $bytes = [System.IO.File]::ReadAllBytes('C:\Users\Public\Desktop\LitterBox.lnk')
        $bytes[0x15] = $bytes[0x15] -bor 0x20
        [System.IO.File]::WriteAllBytes('C:\Users\Public\Desktop\LitterBox.lnk', $bytes)

        Write-Log "Desktop shortcut created with admin privileges" "SUCCESS"
    }
    catch {
        Write-Log "Failed to create desktop shortcut: $($_.Exception.Message)" "WARNING"
    }
}

function Setup-AutoStart {
    Write-Log "Configuring LitterBox auto-start with admin privileges"

    try {
        # Remove any existing registry entry
        Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'LitterBox' -ErrorAction SilentlyContinue

        # Create scheduled task for startup with admin privileges
        $Action = New-ScheduledTaskAction -Execute "$($Script:Config.InstallDir)\litterox.bat"
        $Trigger = New-ScheduledTaskTrigger -AtLogOn
        $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        $Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

        Register-ScheduledTask -TaskName "LitterBox" -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
        Write-Log "Scheduled task configured with admin privileges" "SUCCESS"
    }
    catch {
        Write-Log "Failed to configure auto-start task: $($_.Exception.Message)" "WARNING"
        Write-Log "Falling back to registry method without admin privileges" "WARNING"
        try {
            New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'LitterBox' -Value "$($Script:Config.InstallDir)\litterox.bat" -PropertyType String -Force | Out-Null
            Write-Log "Registry auto-start entry created (requires manual admin)" "SUCCESS"
        }
        catch {
            Write-Log "Failed to create registry auto-start entry: $($_.Exception.Message)" "ERROR"
        }
    }
}

# Main execution flow
try {
    Write-Log "=== LitterBox Malware Analysis Platform Setup Started ===" "SUCCESS"
    Initialize-Environment
    Set-DefenderExclusions
    Install-Prerequisites
    Install-Chocolatey
    Install-Dependencies
    Install-DebugTools
    Prep-SandBox
    Install-LitterBox
    Install-RedEdrRuntime
    Configure-Firewall
    Configure-SSH
    Create-StartupFiles
    Setup-AutoStart
    Enable-RedEdrTestSigning
    Restart-ForTestSigning
    Write-Log "=== LitterBox Setup Completed Successfully ===" "SUCCESS"
}
catch {
    Write-Log "Setup failed: $($_.Exception.Message)" "ERROR"
    Write-Log "Check log file: $($Script:Config.LogFile)" "ERROR"
    exit 1
}

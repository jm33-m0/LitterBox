# Restart the LitterBox Flask task inside the sandbox guest so it reloads
# Config/edr_profiles/*.yml. The scheduled task runs as SYSTEM; stopping the
# task does not always reap the child Python tree, so stop any remaining
# litterbox.py processes explicitly before starting it again.
$ErrorActionPreference = 'Continue'

Stop-ScheduledTask -TaskName 'LitterBox' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Get-CimInstance Win32_Process |
    Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -match 'litterbox\.py' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 2

Start-ScheduledTask -TaskName 'LitterBox'
Start-Sleep -Seconds 5

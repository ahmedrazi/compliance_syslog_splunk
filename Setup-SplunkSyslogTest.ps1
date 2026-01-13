# ============================================================================
# Splunk Docker Test Environment with Syslog Input (PowerShell for Windows)
# ============================================================================
# This script sets up a Splunk container for testing syslog integration
# with the NX-OS Compliance Checker
#
# Usage: .\Setup-SplunkSyslogTest.ps1
# ============================================================================

param(
    [string]$SplunkPassword = "TestPassword123!",
    [string]$ContainerName = "splunk-syslog-test",
    [int]$WebPort = 8000,
    [int]$HecPort = 8088,
    [int]$SyslogUdpPort = 1514,
    [int]$SyslogTcpPort = 1515,
    [string]$IndexName = "network_compliance",
    [string]$HecToken = "test-hec-token-12345"
)

$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "Splunk Docker Test Environment Setup" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Configuration:" -ForegroundColor Yellow
Write-Host "  Container Name:    $ContainerName"
Write-Host "  Web UI Port:       $WebPort"
Write-Host "  HEC Port:          $HecPort"
Write-Host "  Syslog UDP Port:   $SyslogUdpPort"
Write-Host "  Syslog TCP Port:   $SyslogTcpPort"
Write-Host "  Index:             $IndexName"
Write-Host "  Password:          $SplunkPassword"
Write-Host ""

# Check if Docker is running
try {
    docker info | Out-Null
} catch {
    Write-Host "[ERROR] Docker is not running. Please start Docker Desktop first." -ForegroundColor Red
    exit 1
}

# Stop and remove existing container if it exists
$existingContainer = docker ps -a --format '{{.Names}}' | Where-Object { $_ -eq $ContainerName }
if ($existingContainer) {
    Write-Host "[CLEANUP] Stopping and removing existing container..." -ForegroundColor Yellow
    docker stop $ContainerName 2>$null
    docker rm $ContainerName 2>$null
}

# Create configuration directory
$configDir = Join-Path $PWD "splunk-test-config"
Write-Host "[SETUP] Creating configuration directory: $configDir" -ForegroundColor Green

if (Test-Path $configDir) {
    Remove-Item -Path $configDir -Recurse -Force
}
New-Item -ItemType Directory -Path $configDir -Force | Out-Null

# Create inputs.conf for syslog
Write-Host "[CONFIG] Creating syslog input configuration..." -ForegroundColor Green
$inputsConf = @"
# Syslog UDP Input
[udp://1514]
connection_host = ip
sourcetype = nxos:compliance:syslog
index = network_compliance
no_priority_stripping = false
no_appending_timestamp = false

# Syslog TCP Input  
[tcp://1515]
connection_host = ip
sourcetype = nxos:compliance:syslog
index = network_compliance
"@
$inputsConf | Out-File -FilePath (Join-Path $configDir "inputs.conf") -Encoding UTF8

# Create indexes.conf
Write-Host "[CONFIG] Creating index configuration..." -ForegroundColor Green
$indexesConf = @"
[network_compliance]
coldPath = `$SPLUNK_DB/network_compliance/colddb
enableDataIntegrityControl = false
enableTsidxReduction = false
homePath = `$SPLUNK_DB/network_compliance/db
maxTotalDataSizeMB = 512000
thawedPath = `$SPLUNK_DB/network_compliance/thaweddb
"@
$indexesConf | Out-File -FilePath (Join-Path $configDir "indexes.conf") -Encoding UTF8

# Create props.conf for JSON parsing
Write-Host "[CONFIG] Creating props configuration..." -ForegroundColor Green
$propsConf = @"
[nxos:compliance:syslog]
SHOULD_LINEMERGE = false
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%6N%Z
MAX_TIMESTAMP_LOOKAHEAD = 32
KV_MODE = json
TRUNCATE = 10000

[source::udp:1514]
SHOULD_LINEMERGE = false

[source::tcp:1515]
SHOULD_LINEMERGE = false
"@
$propsConf | Out-File -FilePath (Join-Path $configDir "props.conf") -Encoding UTF8

# Start Splunk container
Write-Host ""
Write-Host "[DOCKER] Starting Splunk container..." -ForegroundColor Green
Write-Host "         This may take a few minutes to download the image on first run..." -ForegroundColor Gray

$dockerCmd = @"
docker run -d `
    --name $ContainerName `
    -p ${WebPort}:8000 `
    -p ${HecPort}:8088 `
    -p ${SyslogUdpPort}:1514/udp `
    -p ${SyslogTcpPort}:1515/tcp `
    -e SPLUNK_START_ARGS="--accept-license" `
    -e SPLUNK_PASSWORD="$SplunkPassword" `
    -e SPLUNK_HEC_TOKEN="$HecToken" `
    -v "${configDir}:/opt/splunk/etc/system/local/" `
    splunk/splunk:latest
"@

Invoke-Expression $dockerCmd

Write-Host ""
Write-Host "[WAIT] Waiting for Splunk to start (this may take 2-3 minutes)..." -ForegroundColor Yellow

# Wait for Splunk to be ready
$maxWait = 180
$waited = 0
$ready = $false

while ($waited -lt $maxWait) {
    $logs = docker logs $ContainerName 2>&1
    if ($logs -match "Ansible playbook complete") {
        $ready = $true
        break
    }
    Write-Host "." -NoNewline
    Start-Sleep -Seconds 5
    $waited += 5
}

Write-Host ""

if (-not $ready) {
    Write-Host "[WARNING] Timeout waiting for Splunk. Check logs with: docker logs $ContainerName" -ForegroundColor Yellow
}

# Wait a bit more for services to fully initialize
Start-Sleep -Seconds 15

# Create the index via CLI
Write-Host "[INDEX] Creating network_compliance index..." -ForegroundColor Green
docker exec $ContainerName /opt/splunk/bin/splunk add index network_compliance `
    -auth "admin:$SplunkPassword" 2>$null

# Enable syslog inputs via CLI
Write-Host "[INPUT] Enabling syslog UDP input on port 1514..." -ForegroundColor Green
docker exec $ContainerName /opt/splunk/bin/splunk add udp 1514 `
    -sourcetype nxos:compliance:syslog `
    -index network_compliance `
    -auth "admin:$SplunkPassword" 2>$null

Write-Host "[INPUT] Enabling syslog TCP input on port 1515..." -ForegroundColor Green
docker exec $ContainerName /opt/splunk/bin/splunk add tcp 1515 `
    -sourcetype nxos:compliance:syslog `
    -index network_compliance `
    -auth "admin:$SplunkPassword" 2>$null

# Restart Splunk to apply configurations
Write-Host "[RESTART] Restarting Splunk to apply configurations..." -ForegroundColor Green
docker exec $ContainerName /opt/splunk/bin/splunk restart

# Wait for restart
Write-Host "[WAIT] Waiting for Splunk restart..." -ForegroundColor Yellow
Start-Sleep -Seconds 30

Write-Host ""
Write-Host "==============================================" -ForegroundColor Green
Write-Host "[OK] Splunk Test Environment Ready!" -ForegroundColor Green
Write-Host "==============================================" -ForegroundColor Green
Write-Host ""
Write-Host "Connection Details:" -ForegroundColor Cyan
Write-Host "  ─────────────────────────────────────────" -ForegroundColor DarkGray
Write-Host "  Splunk Web UI:     " -NoNewline; Write-Host "http://localhost:$WebPort" -ForegroundColor Yellow
Write-Host "  Username:          " -NoNewline; Write-Host "admin" -ForegroundColor Yellow
Write-Host "  Password:          " -NoNewline; Write-Host "$SplunkPassword" -ForegroundColor Yellow
Write-Host "  ─────────────────────────────────────────" -ForegroundColor DarkGray
Write-Host "  Syslog UDP:        " -NoNewline; Write-Host "localhost:$SyslogUdpPort" -ForegroundColor Yellow
Write-Host "  Syslog TCP:        " -NoNewline; Write-Host "localhost:$SyslogTcpPort" -ForegroundColor Yellow
Write-Host "  ─────────────────────────────────────────" -ForegroundColor DarkGray
Write-Host "  HEC Endpoint:      " -NoNewline; Write-Host "https://localhost:$HecPort" -ForegroundColor Yellow
Write-Host "  HEC Token:         " -NoNewline; Write-Host "$HecToken" -ForegroundColor Yellow
Write-Host "  ─────────────────────────────────────────" -ForegroundColor DarkGray
Write-Host "  Index:             " -NoNewline; Write-Host "$IndexName" -ForegroundColor Yellow
Write-Host ""

Write-Host "Test Commands:" -ForegroundColor Cyan
Write-Host ""
Write-Host "  # Test syslog UDP:" -ForegroundColor White
Write-Host '  python nxos_compliance_checker_v2_6_multifile.py `' -ForegroundColor Gray
Write-Host '      sample_config_insecure.txt `' -ForegroundColor Gray
Write-Host '      --no-emoji `' -ForegroundColor Gray
Write-Host "      --syslog-host localhost ``" -ForegroundColor Gray
Write-Host "      --syslog-port $SyslogUdpPort ``" -ForegroundColor Gray
Write-Host '      --syslog-protocol udp' -ForegroundColor Gray
Write-Host ""
Write-Host "  # Test syslog TCP:" -ForegroundColor White
Write-Host '  python nxos_compliance_checker_v2_6_multifile.py `' -ForegroundColor Gray
Write-Host '      sample_config_insecure.txt `' -ForegroundColor Gray
Write-Host '      --no-emoji `' -ForegroundColor Gray
Write-Host "      --syslog-host localhost ``" -ForegroundColor Gray
Write-Host "      --syslog-port $SyslogTcpPort ``" -ForegroundColor Gray
Write-Host '      --syslog-protocol tcp' -ForegroundColor Gray
Write-Host ""
Write-Host "  # Test HEC (for comparison):" -ForegroundColor White
Write-Host '  python nxos_compliance_checker_v2_6_multifile.py `' -ForegroundColor Gray
Write-Host '      sample_config_insecure.txt `' -ForegroundColor Gray
Write-Host '      --no-emoji `' -ForegroundColor Gray
Write-Host "      --splunk-url https://localhost:$HecPort ``" -ForegroundColor Gray
Write-Host "      --splunk-token $HecToken ``" -ForegroundColor Gray
Write-Host '      --splunk-no-verify-ssl' -ForegroundColor Gray
Write-Host ""

Write-Host "Splunk Search Query:" -ForegroundColor Cyan
Write-Host '  index=network_compliance | stats count by sourcetype, event_type, hostname' -ForegroundColor Gray
Write-Host ""

Write-Host "Container Management:" -ForegroundColor Cyan
Write-Host "  Stop:    docker stop $ContainerName" -ForegroundColor Gray
Write-Host "  Start:   docker start $ContainerName" -ForegroundColor Gray
Write-Host "  Remove:  docker rm $ContainerName" -ForegroundColor Gray
Write-Host "  Logs:    docker logs $ContainerName" -ForegroundColor Gray
Write-Host ""

# Open browser to Splunk UI
$openBrowser = Read-Host "Open Splunk Web UI in browser? (Y/n)"
if ($openBrowser -ne 'n' -and $openBrowser -ne 'N') {
    Start-Process "http://localhost:$WebPort"
}

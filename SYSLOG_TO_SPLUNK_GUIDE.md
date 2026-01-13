# Syslog to Splunk Integration Guide
## NX-OS Compliance Checker v2.6 - Syslog Method (Recommended)

---

## 🎯 **Why Syslog Instead of HEC?**

### **✅ Advantages of Syslog:**
1. **No Authentication** - No token management needed
2. **No CyberArk Required** - No credential rotation issues
3. **Standard Protocol** - RFC 3164/5424 compliant
4. **Existing Infrastructure** - Use your current syslog collectors
5. **Firewall-Friendly** - Standard ports (514 UDP/TCP, 601 TCP, 6514 TLS)
6. **Vendor-Neutral** - Works with any syslog receiver
7. **Simpler Deployment** - No API configuration needed

### **❌ When HEC Might Be Better:**
- Need guaranteed delivery (HTTP acknowledgments)
- Large batch uploads (>1000 events)
- Need to track individual event ACKs

---

## 🚀 **Quick Start**

### **Command (UDP to Splunk Syslog):**

```powershell
python nxos_compliance_checker_v2_6_multifile.py `
    --config-dir "C:\Users\RAhmed43\OneDrive - T-Mobile USA\Documents\nxos" `
    --policy .\nxos_compliance_policy_v2.5.yaml `
    --no-emoji `
    --syslog-host splunk.t-mobile.com `
    --syslog-port 514 `
    --syslog-protocol udp `
    --parallel 4
```

**That's it!** No token, no CyberArk, no authentication. 🎉

---

## 📋 **Splunk Configuration**

### **Step 1: Enable Syslog Input in Splunk**

#### **Via Splunk Web UI:**
1. Settings → Data Inputs → UDP/TCP
2. Click "New Local UDP" or "New Local TCP"
3. **Port:** 514 (or custom port like 5514)
4. **Source type:** `syslog` or create custom `nxos:compliance:syslog`
5. **Index:** `network_compliance`
6. **Source:** `nxos_compliance_checker`
7. Click "Save"

#### **Via inputs.conf (Server/Forwarder):**

```ini
# /opt/splunk/etc/system/local/inputs.conf
# or /opt/splunkforwarder/etc/system/local/inputs.conf

[udp://514]
connection_host = ip
sourcetype = nxos:compliance:syslog
index = network_compliance
no_priority_stripping = false
no_appending_timestamp = false

[tcp://601]
connection_host = ip
sourcetype = nxos:compliance:syslog
index = network_compliance
```

#### **Restart Splunk:**
```bash
/opt/splunk/bin/splunk restart
# or
/opt/splunkforwarder/bin/splunk restart
```

---

## 🔧 **Command-Line Arguments**

### **Required Arguments:**
```
--syslog-host HOSTNAME
    Syslog server hostname or IP
    Example: splunk.t-mobile.com or 10.1.1.100

--syslog-port PORT
    Syslog port (default: 514)
    Common ports:
      514  - UDP (default)
      601  - TCP
      6514 - TCP with TLS

--syslog-protocol {udp,tcp}
    Protocol (default: udp)
```

### **Optional Arguments:**
```
--syslog-facility {KERN,USER,DAEMON,LOCAL0-LOCAL7,...}
    Syslog facility (default: LOCAL4)
    Recommended: LOCAL4, LOCAL5, or LOCAL6 for network apps

--syslog-format {rfc3164,rfc5424}
    Message format (default: rfc5424)
    rfc5424 - Modern format (recommended)
    rfc3164 - Legacy BSD format

--syslog-app-name NAME
    Application name in syslog (default: nxos_compliance)

--syslog-use-tls
    Use TLS for TCP connections (secure)

--syslog-skip-passed
    Only send failures/warnings (saves bandwidth)

--syslog-test-connection
    Test connection and exit
```

---

## 📖 **Complete Usage Examples**

### **Example 1: Simple UDP to Splunk**
```powershell
python nxos_compliance_checker_v2_6_multifile.py `
    --config-dir "C:\Users\RAhmed43\OneDrive - T-Mobile USA\Documents\nxos" `
    --policy .\nxos_compliance_policy_v2.5.yaml `
    --no-emoji `
    --syslog-host splunk.t-mobile.com `
    --syslog-port 514 `
    --parallel 4
```

### **Example 2: TCP with Custom Port**
```powershell
python nxos_compliance_checker_v2_6_multifile.py `
    --config-dir "C:\configs" `
    --no-emoji `
    --syslog-host 10.1.1.100 `
    --syslog-port 5514 `
    --syslog-protocol tcp `
    --parallel 4
```

### **Example 3: Secure TLS Connection**
```powershell
python nxos_compliance_checker_v2_6_multifile.py `
    --config-dir "C:\configs" `
    --no-emoji `
    --syslog-host splunk.t-mobile.com `
    --syslog-port 6514 `
    --syslog-protocol tcp `
    --syslog-use-tls `
    --parallel 4
```

### **Example 4: Send Only Failures**
```powershell
python nxos_compliance_checker_v2_6_multifile.py `
    --config-dir "C:\configs" `
    --no-emoji `
    --syslog-host splunk.t-mobile.com `
    --syslog-skip-passed `
    --parallel 4
```

### **Example 5: Test Connection**
```powershell
python nxos_compliance_checker_v2_6_multifile.py `
    --syslog-host splunk.t-mobile.com `
    --syslog-port 514 `
    --syslog-test-connection
```

**Expected Output:**
```
✅ Successfully connected to syslog server splunk.t-mobile.com:514 (UDP)
```

---

## 🔍 **Splunk Search Queries**

### **Verify Data is Arriving:**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog
| stats count by host, event_type
```

### **View All Devices:**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog event_type="compliance_summary"
| table hostname, grade, percentage, passed_count, failed_count
| sort -percentage
```

### **Search Specific Device:**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog hostname="ARAAR031"
| stats count by event_type, status
```

### **Failed Checks Only:**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog event_type="compliance_check" status="FAIL"
| table hostname, check_id, check_name, severity, message
| sort hostname, severity
```

### **Critical Failures:**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog 
    event_type="compliance_check" 
    status="FAIL" 
    severity="CRITICAL"
| stats count by hostname, check_name
| sort -count
```

### **Compliance Score Over Time:**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog event_type="compliance_summary"
| timechart avg(percentage) by hostname
```

---

## 🏗️ **Architecture Options**

### **Option 1: Direct to Splunk Indexer**
```
Script → Splunk Indexer (Port 514 UDP/TCP)
```

**Pros:**
- Simplest setup
- No intermediate components

**Cons:**
- Splunk indexer must accept syslog directly
- Less flexible

### **Option 2: Via Syslog Collector (Recommended)**
```
Script → Syslog-ng/Rsyslog → Splunk Heavy Forwarder → Splunk Indexer
```

**Pros:**
- Centralized syslog management
- Buffer/queue capabilities
- Can send to multiple destinations
- Production-grade reliability

**Cons:**
- More components to configure

### **Option 3: Via Splunk Universal Forwarder**
```
Script → Local Syslog File → Splunk UF → Splunk Indexer
```

**Pros:**
- Guaranteed delivery
- Local buffering
- Splunk native forwarding

**Cons:**
- Requires file system access
- More complex setup

---

## 🎨 **Syslog Message Format**

### **RFC 5424 Format (Default):**
```
<134>1 2025-12-10T15:30:45.123Z NEXUS-01 nxos_compliance - - - {"event_type":"compliance_check","hostname":"NEXUS-01","check_id":"NX-SYS-001","status":"FAIL",...}
```

**Components:**
- `<134>` - Priority (Facility: LOCAL4, Severity: INFO)
- `1` - Version
- `2025-12-10T15:30:45.123Z` - ISO 8601 timestamp
- `NEXUS-01` - Hostname
- `nxos_compliance` - Application name
- `-` - Process ID (none)
- `-` - Message ID (none)
- `-` - Structured data (none)
- `{...}` - JSON payload

### **RFC 3164 Format (Legacy):**
```
<134>Dec 10 15:30:45 NEXUS-01 nxos_compliance: {"event_type":"compliance_check","hostname":"NEXUS-01",...}
```

---

## 🛡️ **Security Considerations**

### **Use TLS for Production:**
```powershell
--syslog-protocol tcp `
--syslog-use-tls `
--syslog-port 6514
```

**Benefits:**
- ✅ Encrypted transmission
- ✅ Data integrity
- ✅ Server authentication

### **Firewall Rules:**

**For UDP (Port 514):**
```powershell
# Windows Firewall
New-NetFirewallRule -DisplayName "Syslog Out" -Direction Outbound -Protocol UDP -RemotePort 514 -Action Allow

# Check if port is reachable
Test-NetConnection -ComputerName splunk.t-mobile.com -Port 514
```

**For TCP (Port 601):**
```powershell
New-NetFirewallRule -DisplayName "Syslog TCP Out" -Direction Outbound -Protocol TCP -RemotePort 601 -Action Allow

Test-NetConnection -ComputerName splunk.t-mobile.com -Port 601
```

---

## 📊 **Comparison: Syslog vs HEC**

| Feature | **Syslog** ⭐ | **HEC** |
|---------|------------|---------|
| **Authentication** | None | Token required |
| **Token Management** | Not needed | CyberArk integration |
| **Setup Complexity** | ⭐⭐⭐⭐⭐ Very Simple | ⭐⭐⭐ Moderate |
| **Port** | 514 (standard) | 8088 (custom) |
| **Protocol** | UDP/TCP/TLS | HTTPS |
| **Guaranteed Delivery** | TCP: Yes, UDP: No | Yes |
| **Firewall-Friendly** | ⭐⭐⭐⭐⭐ Standard | ⭐⭐⭐ Custom |
| **Existing Infrastructure** | ⭐⭐⭐⭐⭐ Usually present | May need setup |
| **Performance** | ⭐⭐⭐⭐⭐ Fast (UDP) | ⭐⭐⭐⭐ Good |
| **Security** | TLS available | HTTPS (TLS) |
| **Vendor Lock-in** | None | Splunk-specific |

**Recommendation:** Use **Syslog** for simplicity and standard compliance.

---

## 🔄 **Production Deployment**

### **Batch Script for Daily Scan:**

```batch
@echo off
REM Daily NX-OS Compliance Scan via Syslog
REM =========================================

SET SCRIPT_DIR=C:\Users\RAhmed43\OneDrive - T-Mobile USA\Documents\compliance_adv_splunk
SET CONFIG_DIR=C:\Users\RAhmed43\OneDrive - T-Mobile USA\Documents\nxos
SET LOG_DIR=C:\compliance_logs
SET TIMESTAMP=%date:~-4,4%%date:~-10,2%%date:~-7,2%

if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"

cd /d "%SCRIPT_DIR%"

python nxos_compliance_checker_v2_6_multifile.py ^
    --config-dir "%CONFIG_DIR%" ^
    --policy .\nxos_compliance_policy_v2.5.yaml ^
    --no-emoji ^
    --syslog-host splunk.t-mobile.com ^
    --syslog-port 514 ^
    --syslog-protocol udp ^
    --parallel 4 ^
    --format json ^
    --output "%LOG_DIR%\compliance_%TIMESTAMP%.json" ^
    > "%LOG_DIR%\scan_%TIMESTAMP%.log" 2>&1

if %ERRORLEVEL% EQU 0 (
    echo [SUCCESS] Compliance scan completed
) else (
    echo [ERROR] Compliance scan failed
)

exit /b %ERRORLEVEL%
```

### **PowerShell Wrapper:**

```powershell
# compliance_scan.ps1
$ErrorActionPreference = "Stop"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

try {
    python nxos_compliance_checker_v2_6_multifile.py `
        --config-dir "C:\Users\RAhmed43\OneDrive - T-Mobile USA\Documents\nxos" `
        --policy .\nxos_compliance_policy_v2.5.yaml `
        --no-emoji `
        --syslog-host splunk.t-mobile.com `
        --syslog-port 514 `
        --parallel 4 `
        --format json `
        --output "C:\reports\compliance_$timestamp.json"
    
    Write-Host "✅ Compliance scan completed successfully"
    
} catch {
    Write-Host "❌ Compliance scan failed: $_"
    exit 1
}
```

---

## 🧪 **Testing & Validation**

### **Step 1: Test Syslog Connectivity**
```powershell
python syslog_sender.py `
    --syslog-host splunk.t-mobile.com `
    --syslog-port 514 `
    --syslog-protocol udp `
    --syslog-test-connection
```

**Expected:**
```
✅ Successfully connected to syslog server splunk.t-mobile.com:514 (UDP)
```

### **Step 2: Send Test Events**
```powershell
python syslog_sender.py `
    --syslog-host splunk.t-mobile.com `
    --syslog-port 514
```

**Expected:**
```
Sending test events to splunk.t-mobile.com:514 (UDP)...
  ✅ Sent: Test event 1
  ✅ Sent: Test event 2
  ✅ Sent: Test event 3

Statistics:
  Events sent: 3
  Events failed: 0
```

### **Step 3: Verify in Splunk**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog earliest=-5m
| table _time, host, event_type, message
```

### **Step 4: Run Full Scan**
```powershell
python nxos_compliance_checker_v2_6_multifile.py `
    sample_config.txt `
    --no-emoji `
    --syslog-host splunk.t-mobile.com
```

**Expected:**
```
[OK] [SUCCESS] Sent 105 events to syslog
```

### **Step 5: Verify Device Data**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog hostname="*"
| stats count by hostname, event_type
```

---

## 🐛 **Troubleshooting**

### **Issue 1: "Connection timeout"**

**Check network connectivity:**
```powershell
Test-NetConnection -ComputerName splunk.t-mobile.com -Port 514
```

**Solution:**
- Verify firewall allows outbound UDP/TCP 514
- Confirm syslog server is listening
- Try alternate port (5514, 601, 6514)

### **Issue 2: "No data in Splunk"**

**Check Splunk inputs:**
```bash
/opt/splunk/bin/splunk list inputstatus
```

**Check Splunk logs:**
```bash
tail -f /opt/splunk/var/log/splunk/splunkd.log | grep syslog
```

**Verify sourcetype:**
```spl
index=network_compliance | stats count by sourcetype
```

### **Issue 3: "Events dropped (UDP)"**

**Solution: Switch to TCP**
```powershell
--syslog-protocol tcp `
--syslog-port 601
```

TCP provides guaranteed delivery, UDP may drop packets under load.

### **Issue 4: "Message truncated"**

**RFC 3164 limit: 1024 bytes**
**RFC 5424 limit: 2048 bytes**

**Solution: Use RFC 5424**
```powershell
--syslog-format rfc5424
```

---

## 🎯 **Best Practices**

### **1. Use TCP for Production**
```powershell
--syslog-protocol tcp
```
TCP ensures delivery, UDP is faster but may lose packets.

### **2. Enable TLS for Security**
```powershell
--syslog-protocol tcp `
--syslog-use-tls `
--syslog-port 6514
```

### **3. Use Appropriate Facility**
```powershell
--syslog-facility LOCAL4
```
LOCAL0-LOCAL7 are for custom applications.

### **4. Consider Skip Passed for High Volume**
```powershell
--syslog-skip-passed
```
Reduces bandwidth by 50-70% (only sends failures/warnings).

### **5. Monitor Syslog Performance**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog
| timechart count by event_type
```

---

## 📞 **Summary**

### **Why Syslog to Splunk?**
✅ **No authentication required** - No token management  
✅ **No CyberArk needed** - No credential rotation  
✅ **Standard protocol** - RFC compliant  
✅ **Simple setup** - Just hostname and port  
✅ **Firewall-friendly** - Standard ports  
✅ **Vendor-neutral** - Works with any receiver  

### **Quick Command:**
```powershell
python nxos_compliance_checker_v2_6_multifile.py `
    --config-dir "C:\Users\RAhmed43\OneDrive - T-Mobile USA\Documents\nxos" `
    --policy .\nxos_compliance_policy_v2.5.yaml `
    --no-emoji `
    --syslog-host splunk.t-mobile.com `
    --parallel 4
```

### **Search in Splunk:**
```spl
index=network_compliance sourcetype=nxos:compliance:syslog hostname="ARAAR031"
```

**That's it - No tokens, no CyberArk, just pure syslog simplicity!** 🎉

---

**Version:** 1.0  
**Last Updated:** December 10, 2025  
**Feature:** Syslog to Splunk Integration

#!/usr/bin/env python3
"""
Syslog Connection Test Script
=============================
Test syslog connectivity to Splunk before running full compliance scan.

Usage:
    python test_syslog_connection.py --host localhost --port 1514 --protocol udp
    python test_syslog_connection.py --host localhost --port 1515 --protocol tcp
"""

import socket
import json
import datetime
import argparse
import sys
import time


def send_test_syslog_udp(host: str, port: int, message: str) -> tuple:
    """Send test message via UDP syslog"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        sock.sendto(message.encode('utf-8'), (host, port))
        sock.close()
        return (True, None)
    except Exception as e:
        return (False, str(e))


def send_test_syslog_tcp(host: str, port: int, message: str) -> tuple:
    """Send test message via TCP syslog"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect((host, port))
        
        # TCP syslog with newline framing
        framed_message = message + '\n'
        sock.sendall(framed_message.encode('utf-8'))
        sock.close()
        return (True, None)
    except Exception as e:
        return (False, str(e))


def format_syslog_message(facility: int, severity: int, hostname: str, 
                          app_name: str, message: str) -> str:
    """Format message in RFC 5424 format"""
    priority = (facility * 8) + severity
    version = 1
    timestamp = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'
    
    return f"<{priority}>{version} {timestamp} {hostname} {app_name} - - - {message}"


def main():
    parser = argparse.ArgumentParser(
        description='Test Syslog Connection to Splunk',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    # Test UDP connection (default)
    python test_syslog_connection.py --host localhost --port 1514

    # Test TCP connection
    python test_syslog_connection.py --host localhost --port 1515 --protocol tcp

    # Send multiple test events
    python test_syslog_connection.py --host localhost --port 1514 --count 5
    
    # Test with Docker Splunk container
    python test_syslog_connection.py --host localhost --port 1514 --protocol udp
        """
    )
    
    parser.add_argument('--host', required=True, help='Syslog server hostname or IP')
    parser.add_argument('--port', type=int, default=514, help='Syslog port (default: 514)')
    parser.add_argument('--protocol', choices=['udp', 'tcp'], default='udp', 
                       help='Protocol (default: udp)')
    parser.add_argument('--count', type=int, default=3, help='Number of test events (default: 3)')
    parser.add_argument('--facility', type=int, default=20, help='Syslog facility (default: 20=LOCAL4)')
    parser.add_argument('--app-name', default='nxos_compliance_test', help='Application name')
    
    args = parser.parse_args()
    
    print("")
    print("=" * 60)
    print("Syslog Connection Test")
    print("=" * 60)
    print(f"Target:    {args.host}:{args.port} ({args.protocol.upper()})")
    print(f"Events:    {args.count}")
    print(f"Facility:  {args.facility} (LOCAL{args.facility - 16})" if args.facility >= 16 else f"Facility:  {args.facility}")
    print("=" * 60)
    print("")
    
    # Send function based on protocol
    send_func = send_test_syslog_udp if args.protocol == 'udp' else send_test_syslog_tcp
    
    success_count = 0
    fail_count = 0
    
    # Test events
    test_events = [
        {
            "event_type": "test_connection",
            "test_id": 1,
            "message": "Syslog connection test - PASS event",
            "status": "PASS",
            "timestamp": datetime.datetime.now().isoformat()
        },
        {
            "event_type": "test_connection",
            "test_id": 2,
            "message": "Syslog connection test - FAIL event",
            "status": "FAIL",
            "timestamp": datetime.datetime.now().isoformat()
        },
        {
            "event_type": "compliance_summary",
            "hostname": "TEST-DEVICE-01",
            "grade": "A",
            "percentage": 95.5,
            "passed_count": 100,
            "failed_count": 4,
            "total_checks": 104,
            "timestamp": datetime.datetime.now().isoformat()
        },
        {
            "event_type": "compliance_check",
            "hostname": "TEST-DEVICE-01",
            "check_id": "NX-SYS-001",
            "check_name": "Guest Shell Disabled",
            "category": "System Hardening",
            "severity": "CRITICAL",
            "status": "PASS",
            "message": "Guest Shell is correctly disabled",
            "timestamp": datetime.datetime.now().isoformat()
        },
        {
            "event_type": "compliance_check",
            "hostname": "TEST-DEVICE-01",
            "check_id": "NX-MP-003",
            "check_name": "AAA Authentication Login",
            "category": "Management Plane",
            "severity": "CRITICAL",
            "status": "FAIL",
            "message": "AAA authentication not configured",
            "timestamp": datetime.datetime.now().isoformat()
        }
    ]
    
    # Send events
    events_to_send = test_events[:args.count] if args.count < len(test_events) else test_events * (args.count // len(test_events) + 1)
    events_to_send = events_to_send[:args.count]
    
    print("Sending test events...")
    print("")
    
    for i, event in enumerate(events_to_send, 1):
        # Format as JSON
        json_payload = json.dumps(event)
        
        # Map status to severity
        severity_map = {'PASS': 6, 'FAIL': 3, 'WARN': 4}
        severity = severity_map.get(event.get('status', 'INFO'), 6)
        
        # Format syslog message
        hostname = event.get('hostname', socket.gethostname())
        syslog_msg = format_syslog_message(
            facility=args.facility,
            severity=severity,
            hostname=hostname,
            app_name=args.app_name,
            message=json_payload
        )
        
        # Send
        success, error = send_func(args.host, args.port, syslog_msg)
        
        if success:
            success_count += 1
            status_icon = "[OK]"
            status_color = "32"  # Green
        else:
            fail_count += 1
            status_icon = "[FAIL]"
            status_color = "31"  # Red
        
        event_type = event.get('event_type', 'unknown')
        event_status = event.get('status', 'N/A')
        
        print(f"  [{i}/{len(events_to_send)}] {status_icon} {event_type}: {event_status}", end="")
        if not success:
            print(f" - Error: {error}")
        else:
            print("")
        
        # Small delay between events
        time.sleep(0.1)
    
    # Summary
    print("")
    print("=" * 60)
    print("Results Summary")
    print("=" * 60)
    print(f"  Total Events:    {len(events_to_send)}")
    print(f"  Sent OK:         {success_count}")
    print(f"  Failed:          {fail_count}")
    print("")
    
    if success_count > 0:
        print("[OK] Syslog connection test PASSED!")
        print("")
        print("Next Steps:")
        print("  1. Open Splunk Web UI: http://localhost:8000")
        print("  2. Login: admin / TestPassword123!")
        print("  3. Search: index=network_compliance | head 10")
        print("")
        print("  Or run this search to see your test events:")
        print('  index=network_compliance sourcetype="nxos:compliance:syslog" event_type="test_connection"')
        print("")
        
        if args.protocol == 'udp':
            print("  Note: UDP is best-effort. Events might not appear if:")
            print("        - Firewall blocking UDP")
            print("        - Splunk not listening on the port")
            print("        - Network issues")
            print("")
            print("  Try TCP if events don't appear:")
            print(f"  python test_syslog_connection.py --host {args.host} --port 1515 --protocol tcp")
    else:
        print("[FAIL] Syslog connection test FAILED!")
        print("")
        print("Troubleshooting:")
        print(f"  1. Check if Splunk is running: docker ps | grep splunk")
        print(f"  2. Check if port is listening: netstat -an | findstr {args.port}")
        print(f"  3. Check firewall rules")
        print(f"  4. Check Docker logs: docker logs splunk-syslog-test")
        print("")
        return 1
    
    return 0


if __name__ == '__main__':
    sys.exit(main())

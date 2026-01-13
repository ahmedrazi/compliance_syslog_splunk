#!/usr/bin/env python3
"""
Syslog Integration Module for NX-OS Compliance Checker
=======================================================

Send compliance results to Splunk via syslog instead of HEC.
Supports RFC 3164 (BSD syslog) and RFC 5424 (modern syslog).

Advantages over HEC:
- No authentication/token management needed
- No CyberArk integration required
- Uses existing syslog infrastructure
- Standard protocol, vendor-neutral

Author: Network Security Team
Version: 1.0
"""

import socket
import json
import datetime
import sys
from typing import Dict, List, Optional, Tuple
from enum import IntEnum


class SyslogFacility(IntEnum):
    """Syslog facility codes (RFC 5424)"""
    KERN = 0        # kernel messages
    USER = 1        # user-level messages
    MAIL = 2        # mail system
    DAEMON = 3      # system daemons
    AUTH = 4        # security/authorization messages
    SYSLOG = 5      # messages generated internally by syslogd
    LPR = 6         # line printer subsystem
    NEWS = 7        # network news subsystem
    UUCP = 8        # UUCP subsystem
    CRON = 9        # clock daemon
    AUTHPRIV = 10   # security/authorization messages (private)
    FTP = 11        # FTP daemon
    LOCAL0 = 16     # local use 0
    LOCAL1 = 17     # local use 1
    LOCAL2 = 18     # local use 2
    LOCAL3 = 19     # local use 3
    LOCAL4 = 20     # local use 4
    LOCAL5 = 21     # local use 5
    LOCAL6 = 22     # local use 6
    LOCAL7 = 23     # local use 7


class SyslogSeverity(IntEnum):
    """Syslog severity levels (RFC 5424)"""
    EMERG = 0       # Emergency: system is unusable
    ALERT = 1       # Alert: action must be taken immediately
    CRIT = 2        # Critical: critical conditions
    ERR = 3         # Error: error conditions
    WARNING = 4     # Warning: warning conditions
    NOTICE = 5      # Notice: normal but significant condition
    INFO = 6        # Informational: informational messages
    DEBUG = 7       # Debug: debug-level messages


class SyslogSender:
    """
    Send compliance results to syslog server (Splunk syslog input).
    Supports UDP, TCP, and TCP with TLS.
    """
    
    def __init__(self,
                 syslog_host: str,
                 syslog_port: int = 514,
                 protocol: str = 'udp',
                 facility: int = SyslogFacility.LOCAL4,
                 app_name: str = 'nxos_compliance',
                 use_rfc5424: bool = True,
                 use_tls: bool = False,
                 timeout: int = 10):
        """
        Initialize syslog sender.
        
        Args:
            syslog_host: Syslog server hostname or IP
            syslog_port: Syslog port (default: 514 for UDP, 601 for TCP, 6514 for TLS)
            protocol: 'udp' or 'tcp'
            facility: Syslog facility code (default: LOCAL4)
            app_name: Application name in syslog message
            use_rfc5424: Use RFC 5424 format (True) or RFC 3164 (False)
            use_tls: Use TLS for TCP connections
            timeout: Socket timeout in seconds
        """
        self.syslog_host = syslog_host
        self.syslog_port = syslog_port
        self.protocol = protocol.lower()
        self.facility = facility
        self.app_name = app_name
        self.use_rfc5424 = use_rfc5424
        self.use_tls = use_tls
        self.timeout = timeout
        
        self.events_sent = 0
        self.events_failed = 0
        self.last_error = None
        
        # TCP socket (reused for TCP connections)
        self.tcp_socket = None
    
    def _map_severity(self, compliance_status: str) -> int:
        """Map compliance status to syslog severity"""
        severity_map = {
            'PASS': SyslogSeverity.INFO,
            'FAIL': SyslogSeverity.ERR,
            'WARN': SyslogSeverity.WARNING,
            'ERROR': SyslogSeverity.CRIT,
            'INFO': SyslogSeverity.INFO
        }
        return severity_map.get(compliance_status.upper(), SyslogSeverity.INFO)
    
    def _calculate_priority(self, severity: int) -> int:
        """Calculate syslog priority value (PRI)"""
        return (self.facility * 8) + severity
    
    def _format_rfc3164(self, severity: int, message: str, hostname: str = None) -> str:
        """
        Format message using RFC 3164 (BSD syslog) format.
        
        Format: <PRI>TIMESTAMP HOSTNAME TAG: MESSAGE
        Example: <132>Dec 10 15:30:45 NEXUS-01 nxos_compliance: {...}
        """
        priority = self._calculate_priority(severity)
        timestamp = datetime.datetime.now().strftime('%b %d %H:%M:%S')
        
        if hostname:
            return f"<{priority}>{timestamp} {hostname} {self.app_name}: {message}"
        else:
            return f"<{priority}>{timestamp} {self.app_name}: {message}"
    
    def _format_rfc5424(self, severity: int, message: str, hostname: str = None) -> str:
        """
        Format message using RFC 5424 (modern syslog) format.
        
        Format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
        Example: <132>1 2025-12-10T15:30:45.123Z NEXUS-01 nxos_compliance - - - {...}
        """
        priority = self._calculate_priority(severity)
        version = 1
        timestamp = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S.%fZ')[:-3] + 'Z'
        host = hostname or socket.gethostname()
        procid = '-'  # Process ID (optional)
        msgid = '-'   # Message ID (optional)
        structured_data = '-'  # Structured data (optional)
        
        return f"<{priority}>{version} {timestamp} {host} {self.app_name} {procid} {msgid} {structured_data} {message}"
    
    def _send_udp(self, message: str) -> Tuple[bool, Optional[str]]:
        """Send message via UDP"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            # UDP syslog messages should not exceed 1024 bytes (RFC 3164)
            # or 2048 bytes (RFC 5424), truncate if necessary
            max_size = 2048 if self.use_rfc5424 else 1024
            if len(message) > max_size:
                message = message[:max_size-3] + '...'
            
            sock.sendto(message.encode('utf-8'), (self.syslog_host, self.syslog_port))
            sock.close()
            
            return (True, None)
            
        except socket.timeout:
            return (False, f"UDP timeout sending to {self.syslog_host}:{self.syslog_port}")
        except Exception as e:
            return (False, f"UDP send error: {str(e)}")
    
    def _send_tcp(self, message: str) -> Tuple[bool, Optional[str]]:
        """Send message via TCP"""
        try:
            # Create new connection if needed
            if not self.tcp_socket:
                if self.use_tls:
                    import ssl
                    context = ssl.create_default_context()
                    raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    raw_socket.settimeout(self.timeout)
                    self.tcp_socket = context.wrap_socket(raw_socket, server_hostname=self.syslog_host)
                    self.tcp_socket.connect((self.syslog_host, self.syslog_port))
                else:
                    self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    self.tcp_socket.settimeout(self.timeout)
                    self.tcp_socket.connect((self.syslog_host, self.syslog_port))
            
            # TCP syslog requires message framing
            # Option 1: Octet counting (RFC 6587) - length prefix
            framed_message = f"{len(message)} {message}"
            
            # Option 2: Non-transparent framing - newline delimiter (more common)
            # framed_message = message + '\n'
            
            self.tcp_socket.sendall(framed_message.encode('utf-8'))
            
            return (True, None)
            
        except socket.timeout:
            self._close_tcp()
            return (False, f"TCP timeout sending to {self.syslog_host}:{self.syslog_port}")
        except Exception as e:
            self._close_tcp()
            return (False, f"TCP send error: {str(e)}")
    
    def _close_tcp(self):
        """Close TCP connection"""
        if self.tcp_socket:
            try:
                self.tcp_socket.close()
            except:
                pass
            self.tcp_socket = None
    
    def send_event(self, 
                   event_data: Dict,
                   hostname: str = None,
                   severity: int = None) -> bool:
        """
        Send a single event to syslog.
        
        Args:
            event_data: Dictionary containing event data
            hostname: Source hostname (for syslog header)
            severity: Syslog severity level (auto-detected if None)
            
        Returns:
            bool: True if sent successfully
        """
        try:
            # Auto-detect severity from event status
            if severity is None:
                status = event_data.get('status', 'INFO')
                severity = self._map_severity(status)
            
            # Convert event to JSON string
            message = json.dumps(event_data)
            
            # Format according to RFC
            if self.use_rfc5424:
                formatted_message = self._format_rfc5424(severity, message, hostname)
            else:
                formatted_message = self._format_rfc3164(severity, message, hostname)
            
            # Send via appropriate protocol
            if self.protocol == 'udp':
                success, error = self._send_udp(formatted_message)
            elif self.protocol == 'tcp':
                success, error = self._send_tcp(formatted_message)
            else:
                success = False
                error = f"Unknown protocol: {self.protocol}"
            
            if success:
                self.events_sent += 1
            else:
                self.events_failed += 1
                self.last_error = error
            
            return success
            
        except Exception as e:
            self.events_failed += 1
            self.last_error = f"Event send error: {str(e)}"
            return False
    
    def send_compliance_results(self,
                                checker,
                                include_summary: bool = True,
                                include_passed: bool = True) -> bool:
        """
        Send compliance checker results to syslog.
        
        Args:
            checker: ProductionComplianceChecker instance
            include_summary: Send summary event
            include_passed: Include passed checks (not just failures)
            
        Returns:
            bool: True if all events sent successfully
        """
        all_success = True
        hostname = checker.device_info.get('hostname', 'Unknown')
        
        # Send summary event
        if include_summary:
            percentage = (checker.total_score / checker.max_score * 100) if checker.max_score > 0 else 0
            
            summary_event = {
                'event_type': 'compliance_summary',
                'hostname': hostname,
                'policy_name': checker.policy['metadata']['policy_name'],
                'policy_version': checker.policy['metadata']['version'],
                'scan_timestamp': datetime.datetime.now().isoformat(),
                'total_score': checker.total_score,
                'max_score': checker.max_score,
                'percentage': round(percentage, 2),
                'grade': checker.get_grade(),
                'passed_count': checker.passed_count,
                'failed_count': checker.failed_count,
                'warning_count': checker.warning_count,
                'total_checks': len(checker.results)
            }
            
            if not self.send_event(summary_event, hostname, SyslogSeverity.NOTICE):
                all_success = False
        
        # Send individual check events
        for result in checker.results:
            # Skip passed checks if requested
            if not include_passed and result['status'] == 'PASS':
                continue
            
            check_event = {
                'event_type': 'compliance_check',
                'hostname': hostname,
                'check_id': result['id'],
                'check_name': result['name'],
                'category': result['category'],
                'severity': result['severity'],
                'status': result['status'],
                'score': result['score'],
                'max_score': result['max_score'],
                'message': result['message'],
                'remediation': result['remediation']
            }
            
            # Map check status to syslog severity
            severity = self._map_severity(result['status'])
            
            if not self.send_event(check_event, hostname, severity):
                all_success = False
        
        return all_success
    
    def get_statistics(self) -> Dict:
        """Get sender statistics"""
        return {
            'events_sent': self.events_sent,
            'events_failed': self.events_failed,
            'last_error': self.last_error
        }
    
    def test_connection(self) -> Tuple[bool, str]:
        """Test syslog server connectivity"""
        test_event = {
            'event_type': 'test',
            'message': 'NX-OS Compliance Checker - Connection Test',
            'timestamp': datetime.datetime.now().isoformat()
        }
        
        success = self.send_event(test_event, severity=SyslogSeverity.INFO)
        
        if success:
            return (True, f"✅ Successfully connected to syslog server {self.syslog_host}:{self.syslog_port} ({self.protocol.upper()})")
        else:
            return (False, f"❌ Failed to connect to syslog server: {self.last_error}")
    
    def close(self):
        """Close connections"""
        if self.protocol == 'tcp':
            self._close_tcp()
    
    def __del__(self):
        """Cleanup on deletion"""
        self.close()


def add_syslog_arguments(parser):
    """Add syslog-related arguments to argparse parser"""
    
    syslog_group = parser.add_argument_group('Syslog Output Options')
    
    syslog_group.add_argument('--syslog-host',
                              help='Syslog server hostname or IP address')
    
    syslog_group.add_argument('--syslog-port',
                              type=int,
                              default=514,
                              help='Syslog server port (default: 514 for UDP, 601 for TCP)')
    
    syslog_group.add_argument('--syslog-protocol',
                              choices=['udp', 'tcp'],
                              default='udp',
                              help='Syslog protocol (default: udp)')
    
    syslog_group.add_argument('--syslog-facility',
                              choices=[f.name for f in SyslogFacility],
                              default='LOCAL4',
                              help='Syslog facility (default: LOCAL4)')
    
    syslog_group.add_argument('--syslog-format',
                              choices=['rfc3164', 'rfc5424'],
                              default='rfc5424',
                              help='Syslog message format (default: rfc5424)')
    
    syslog_group.add_argument('--syslog-app-name',
                              default='nxos_compliance',
                              help='Application name in syslog messages (default: nxos_compliance)')
    
    syslog_group.add_argument('--syslog-use-tls',
                              action='store_true',
                              help='Use TLS for TCP syslog connections')
    
    syslog_group.add_argument('--syslog-skip-passed',
                              action='store_true',
                              help='Only send failed/warning checks to syslog (skip passed checks)')
    
    syslog_group.add_argument('--syslog-test-connection',
                              action='store_true',
                              help='Test syslog connection and exit')


def create_syslog_sender_from_args(args) -> Optional[SyslogSender]:
    """Create SyslogSender from command-line arguments"""
    
    if not hasattr(args, 'syslog_host') or not args.syslog_host:
        return None
    
    # Get facility enum
    facility_name = getattr(args, 'syslog_facility', 'LOCAL4')
    facility = getattr(SyslogFacility, facility_name, SyslogFacility.LOCAL4)
    
    # Determine format
    use_rfc5424 = getattr(args, 'syslog_format', 'rfc5424') == 'rfc5424'
    
    sender = SyslogSender(
        syslog_host=args.syslog_host,
        syslog_port=getattr(args, 'syslog_port', 514),
        protocol=getattr(args, 'syslog_protocol', 'udp'),
        facility=facility,
        app_name=getattr(args, 'syslog_app_name', 'nxos_compliance'),
        use_rfc5424=use_rfc5424,
        use_tls=getattr(args, 'syslog_use_tls', False)
    )
    
    return sender


if __name__ == '__main__':
    """Test syslog sender"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Test Syslog Sender')
    add_syslog_arguments(parser)
    args = parser.parse_args()
    
    if not args.syslog_host:
        print("❌ Error: --syslog-host required")
        parser.print_help()
        sys.exit(1)
    
    sender = create_syslog_sender_from_args(args)
    
    if args.syslog_test_connection:
        success, message = sender.test_connection()
        print(message)
        sys.exit(0 if success else 1)
    
    # Send test events
    print(f"Sending test events to {args.syslog_host}:{args.syslog_port} ({args.syslog_protocol.upper()})...")
    
    test_events = [
        {'event_type': 'test', 'message': 'Test event 1', 'status': 'PASS'},
        {'event_type': 'test', 'message': 'Test event 2', 'status': 'FAIL'},
        {'event_type': 'test', 'message': 'Test event 3', 'status': 'WARN'},
    ]
    
    for event in test_events:
        success = sender.send_event(event)
        status = "✅" if success else "❌"
        print(f"  {status} Sent: {event['message']}")
    
    stats = sender.get_statistics()
    print(f"\nStatistics:")
    print(f"  Events sent: {stats['events_sent']}")
    print(f"  Events failed: {stats['events_failed']}")
    
    sender.close()

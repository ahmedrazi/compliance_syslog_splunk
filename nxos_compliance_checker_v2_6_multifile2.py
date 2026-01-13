#!/usr/bin/env python3
"""
Production-Quality Template Compliance Checker v2.6 with Multi-Config Support
================================================================================

Enhanced enterprise-grade compliance checker with support for processing
multiple device configuration files in a single run.

Key Enhancements (v2.6):
- Process multiple config files via command line
- Scan entire directories with --config-dir
- Glob pattern matching with --glob
- Optional parallel processing with --parallel
- Aggregated cross-device reporting
- Per-device and summary exports

Inherited from v2.5:
- Unified value checking (equals, greater_than, less_than, range)
- Splunk HEC integration for real-time event streaming
- Console, JSON, CSV, and syslog output formats

Version: 2.6
Last Updated: 2025-12-09
"""

# ============================================================================
# CRITICAL: Suppress deprecation warnings BEFORE importing ciscoconfparse2
# ============================================================================
import warnings
import logging

# Suppress ciscoconfparse2 deprecation warnings
warnings.filterwarnings('ignore', message='.*DEPRECATION WARNING.*')
warnings.filterwarnings('ignore', message='.*re_search_children.*')
warnings.filterwarnings('ignore', message='.*find_child_objects.*')
warnings.filterwarnings('ignore', category=DeprecationWarning)
warnings.filterwarnings('ignore', category=UserWarning, module='ciscoconfparse2')

# Suppress loguru logger warnings from ciscoconfparse2
logging.getLogger('ciscoconfparse2').setLevel(logging.ERROR)

# Also suppress loguru if present (ciscoconfparse2 uses it)
try:
    from loguru import logger
    logger.disable('ciscoconfparse2')
except ImportError:
    pass

# Now import ciscoconfparse2 (after warnings are suppressed)
from ciscoconfparse2 import CiscoConfParse
import yaml
import sys
import json
import csv
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Any, Optional
import argparse
import re
import glob
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

# Import Splunk HEC integration
try:
    from splunk_hec_integration import (
        SplunkHECExporter, 
        add_splunk_arguments, 
        create_exporter_from_args
    )
    SPLUNK_AVAILABLE = True
except ImportError:
    SPLUNK_AVAILABLE = False

# Import Syslog integration
try:
    from syslog_sender import (
        SyslogSender,
        add_syslog_arguments,
        create_syslog_sender_from_args
    )
    SYSLOG_AVAILABLE = True
except ImportError:
    SYSLOG_AVAILABLE = False

# Import CyberArk credential provider
try:
    from cyberark_provider import (
        CyberArkCredentialProvider,
        add_cyberark_arguments,
        retrieve_splunk_token_from_cyberark
    )
    CYBERARK_AVAILABLE = True
except ImportError:
    CYBERARK_AVAILABLE = False


@dataclass
class DeviceResult:
    """Container for a single device's compliance results"""
    config_file: str
    hostname: str
    results: List[Dict]
    passed_count: int
    failed_count: int
    warning_count: int
    error_count: int
    total_score: int
    max_score: int
    grade: str
    percentage: float
    scan_time: str
    success: bool = True
    error_message: str = ""


@dataclass
class AggregatedResults:
    """Container for aggregated results across all devices"""
    device_results: List[DeviceResult] = field(default_factory=list)
    total_devices: int = 0
    successful_scans: int = 0
    failed_scans: int = 0
    
    # Aggregate statistics
    total_checks_run: int = 0
    total_passed: int = 0
    total_failed: int = 0
    total_warnings: int = 0
    total_errors: int = 0
    total_score: int = 0
    total_max_score: int = 0
    
    # Grade distribution
    grade_distribution: Dict[str, int] = field(default_factory=lambda: {'A': 0, 'B': 0, 'C': 0, 'D': 0, 'F': 0})
    
    # Devices by compliance status
    compliant_devices: List[str] = field(default_factory=list)  # Grade A or B
    non_compliant_devices: List[str] = field(default_factory=list)  # Grade D or F
    
    def add_result(self, result: DeviceResult):
        """Add a device result and update aggregates"""
        self.device_results.append(result)
        self.total_devices += 1
        
        if result.success:
            self.successful_scans += 1
            self.total_checks_run += len(result.results)
            self.total_passed += result.passed_count
            self.total_failed += result.failed_count
            self.total_warnings += result.warning_count
            self.total_errors += result.error_count
            self.total_score += result.total_score
            self.total_max_score += result.max_score
            
            # Update grade distribution
            if result.grade in self.grade_distribution:
                self.grade_distribution[result.grade] += 1
            
            # Track compliance status
            if result.grade in ['A', 'B']:
                self.compliant_devices.append(result.hostname)
            elif result.grade in ['D', 'F']:
                self.non_compliant_devices.append(result.hostname)
        else:
            self.failed_scans += 1
    
    @property
    def overall_percentage(self) -> float:
        """Calculate overall compliance percentage"""
        if self.total_max_score == 0:
            return 0.0
        return (self.total_score / self.total_max_score) * 100
    
    @property
    def overall_grade(self) -> str:
        """Calculate overall grade across all devices"""
        pct = self.overall_percentage
        if pct >= 90:
            return 'A'
        elif pct >= 80:
            return 'B'
        elif pct >= 70:
            return 'C'
        elif pct >= 60:
            return 'D'
        else:
            return 'F'


class ProductionComplianceChecker:
    """Production-quality template-driven compliance checker with unified value checking"""
    
    def __init__(self, config_file: str, policy_file: str = None, verbose: bool = False, quiet: bool = False, no_emoji: bool = False):
        """
        Initialize checker with config and policy files
        
        Args:
            config_file: Path to device configuration file
            policy_file: Path to YAML policy template (optional)
            verbose: Enable verbose output
            quiet: Suppress banner and progress output (for multi-device runs)
            no_emoji: Disable emoji characters for Windows compatibility
        """
        self.config_file = config_file
        self.verbose = verbose
        self.quiet = quiet
        self.no_emoji = no_emoji
        
        # Auto-detect syntax from policy or default to nxos
        if policy_file and Path(policy_file).exists():
            with open(policy_file, 'r') as f:
                temp_policy = yaml.safe_load(f)
                syntax = temp_policy.get('metadata', {}).get('syntax', 'nxos')
        else:
            syntax = 'nxos'
        
        self.parse = CiscoConfParse(config_file, syntax=syntax)
        
        # Load policy template
        if policy_file is None:
            policy_file = Path(__file__).parent / "nxos_compliance_policy_v2_5.yaml"
        
        if not Path(policy_file).exists():
            raise FileNotFoundError(f"Policy file not found: {policy_file}")
        
        with open(policy_file, 'r') as f:
            self.policy = yaml.safe_load(f)
        
        self.results = []
        self.passed_count = 0
        self.failed_count = 0
        self.warning_count = 0
        self.info_count = 0
        self.error_count = 0
        self.total_score = 0
        self.max_score = 0
        self.device_info = self._extract_device_info()
        
    def _extract_device_info(self) -> Dict[str, str]:
        """Extract device information from configuration"""
        info = {
            'hostname': 'Unknown',
            'version': 'Unknown',
            'platform': 'Unknown'
        }
        
        # Extract hostname - NX-OS format with improved pattern
        hostname_objs = self.parse.find_objects(r'^hostname\s+\S+')
        if hostname_objs:
            match = re.search(r'^hostname\s+(\S+)', hostname_objs[0].text)
            if match:
                info['hostname'] = match.group(1)
        
        # If hostname not found, use filename as fallback
        if info['hostname'] == 'Unknown':
            info['hostname'] = Path(self.config_file).stem
        
        # Extract version info - try multiple NX-OS patterns
        version_patterns = [
            r'^version\s+\S+',
            r'^kickstart:\s+version\s+\S+',
            r'^system:\s+version\s+\S+',
        ]
        
        for pattern in version_patterns:
            version_objs = self.parse.find_objects(pattern)
            if version_objs:
                info['version'] = version_objs[0].text
                break
        
        return info
    
    def _strip_emojis(self, text: str) -> str:
        """Remove emoji characters from text for structured outputs"""
        emoji_map = {
            '✅': '[PASS]',
            '❌': '[FAIL]',
            '⚠️': '[WARN]',
            'ℹ️': '[INFO]',
            '🌟': '',
            '💥': '',
            '📊': ''
        }
        
        result = text
        for emoji, replacement in emoji_map.items():
            result = result.replace(emoji, replacement)
        
        emoji_pattern = re.compile("["
            u"\U0001F600-\U0001F64F"
            u"\U0001F300-\U0001F5FF"
            u"\U0001F680-\U0001F6FF"
            u"\U0001F1E0-\U0001F1FF"
            u"\U00002700-\U000027BF"
            u"\U0000FE00-\U0000FE0F"
            u"\U0001F900-\U0001F9FF"
            "]+", flags=re.UNICODE)
        
        result = emoji_pattern.sub('', result)
        result = ' '.join(result.split())
        
        return result.strip()
    
    def _get_icon(self, status: str) -> str:
        """Get status icon based on no_emoji setting"""
        if self.no_emoji:
            icons = {
                'PASS': '[PASS]', 'FAIL': '[FAIL]', 'WARN': '[WARN]',
                'INFO': '[INFO]', 'ERROR': '[ERROR]',
                'excellent': '[A]', 'good': '[B]', 'fair': '[C]', 
                'poor': '[D]', 'failing': '[F]',
                'check': '[OK]', 'cross': '[X]', 'warning': '[!]',
                'star': '[*]', 'boom': '[!!]', 'chart': '[STATS]',
                'search': '[SCAN]'
            }
        else:
            icons = {
                'PASS': '✅', 'FAIL': '❌', 'WARN': '⚠️',
                'INFO': 'ℹ️', 'ERROR': '❌',
                'excellent': '🌟', 'good': '✅', 'fair': '⚠️',
                'poor': '❌', 'failing': '💥',
                'check': '✅', 'cross': '❌', 'warning': '⚠️',
                'star': '🌟', 'boom': '💥', 'chart': '📊',
                'search': '🔍'
            }
        return icons.get(status, status)
    
    def check_presence(self, check: Dict) -> Tuple[str, str]:
        """Check if a pattern is present in config"""
        pattern = check['pattern']
        objs = self.parse.find_objects(pattern)
        
        if objs:
            return ('PASS', f'{self._get_icon("check")} Found: {objs[0].text}')
        else:
            return ('FAIL', f'{self._get_icon("cross")} Required configuration not found: {pattern}')
    
    def check_absence(self, check: Dict) -> Tuple[str, str]:
        """Check if a pattern is absent from config"""
        pattern = check['pattern']
        objs = self.parse.find_objects(pattern)
        
        if not objs:
            return ('PASS', f'{self._get_icon("check")} Insecure configuration correctly absent')
        else:
            return ('FAIL', f'{self._get_icon("cross")} Insecure configuration found: {objs[0].text}')
    
    def check_value(self, check: Dict) -> Tuple[str, str]:
        """Unified value checking for absolute values and ranges"""
        pattern = check['pattern']
        expected_value = check.get('expected_value', '')
        comparison = check.get('comparison', 'equals')
        unit = check.get('unit', '')
        
        check_type = check.get('check_type', '')
        if check_type == 'value_range':
            comparison = 'range'
        
        objs = self.parse.find_objects(pattern)
        
        if not objs:
            return ('FAIL', f'{self._get_icon("cross")} Configuration not found: {pattern}')
        
        config_line = objs[0].text
        
        match = re.search(r'\d+', config_line)
        if not match:
            return ('FAIL', f'{self._get_icon("cross")} No numeric value found in: {config_line}')
        
        actual_value = int(match.group())
        
        if comparison == 'equals':
            expected = int(expected_value)
            if actual_value == expected:
                return ('PASS', f'{self._get_icon("check")} Value matches required: {actual_value}{unit}')
            else:
                return ('FAIL', f'{self._get_icon("cross")} Value {actual_value}{unit} does not match required value {expected}{unit}')
        
        elif comparison == 'greater_than':
            expected = int(expected_value)
            if actual_value > expected:
                return ('PASS', f'{self._get_icon("check")} Value {actual_value}{unit} > {expected}{unit}')
            else:
                return ('FAIL', f'{self._get_icon("cross")} Value {actual_value}{unit} not > {expected}{unit}')
        
        elif comparison == 'less_than':
            expected = int(expected_value)
            if actual_value < expected:
                return ('PASS', f'{self._get_icon("check")} Value {actual_value}{unit} < {expected}{unit}')
            else:
                return ('FAIL', f'{self._get_icon("cross")} Value {actual_value}{unit} not < {expected}{unit}')
        
        elif comparison == 'range':
            min_val = int(check.get('min_value', 0))
            max_val = int(check.get('max_value', 999999))
            
            if min_val <= actual_value <= max_val:
                return ('PASS', f'{self._get_icon("check")} Optimal value: {actual_value}{unit} (within {min_val}-{max_val}{unit} range)')
            else:
                if actual_value < min_val:
                    return ('WARN', f'{self._get_icon("warning")} Value {actual_value}{unit} below optimal range ({min_val}-{max_val}{unit})')
                else:
                    return ('WARN', f'{self._get_icon("warning")} Value {actual_value}{unit} above optimal range ({min_val}-{max_val}{unit})')
        
        return ('FAIL', f'{self._get_icon("cross")} Unknown comparison type: {comparison}')
    
    def check_vty_lines(self, check: Dict) -> Tuple[str, str]:
        """Check VTY line configurations"""
        parent_pattern = check['parent_pattern']
        child_pattern = check['child_pattern']
        child_not_pattern = check.get('child_not_pattern', None)
        
        vty_lines = self.parse.find_objects(parent_pattern)
        
        if not vty_lines:
            return ('WARN', f'{self._get_icon("INFO")} No VTY lines found')
        
        failed_lines = []
        for vty in vty_lines:
            children = vty.re_search_children(child_pattern)
            
            if not children:
                failed_lines.append(f'{vty.text}: missing {child_pattern}')
                continue
            
            if child_not_pattern:
                bad_children = vty.re_search_children(child_not_pattern)
                if bad_children:
                    failed_lines.append(f'{vty.text}: found {child_not_pattern}')
        
        if failed_lines:
            return ('FAIL', f'{self._get_icon("cross")} {"; ".join(failed_lines)}')
        else:
            return ('PASS', f'{self._get_icon("check")} {len(vty_lines)} VTY line(s) configured correctly')
    
    def check_console_line(self, check: Dict) -> Tuple[str, str]:
        """Check console line configuration"""
        parent_pattern = check['parent_pattern']
        child_pattern = check['child_pattern']
        
        console_lines = self.parse.find_objects(parent_pattern)
        
        if not console_lines:
            return ('WARN', f'{self._get_icon("INFO")} No console lines found')
        
        for console in console_lines:
            children = console.re_search_children(child_pattern)
            if not children:
                return ('FAIL', f'{self._get_icon("cross")} {console.text}: missing {child_pattern}')
        
        return ('PASS', f'{self._get_icon("check")} Console configured correctly')
    
    def check_interface(self, check: Dict) -> Tuple[str, str]:
        """Check interface configurations"""
        interface_pattern = check.get('interface_pattern')
        interface_not_pattern = check.get('interface_not_pattern')
        
        interfaces = self.parse.find_objects(r'^interface')
        
        skip_types = check.get('skip_types', ['Loopback', 'Null'])
        skip_pattern = '|'.join(skip_types)
        
        active_interfaces = [
            intf for intf in interfaces 
            if not re.search(skip_pattern, intf.text, re.IGNORECASE)
        ]
        
        if not active_interfaces:
            return ('WARN', f'{self._get_icon("INFO")} No active interfaces found')
        
        failed_interfaces = []
        
        for intf in active_interfaces:
            if interface_pattern:
                children = intf.re_search_children(interface_pattern)
                if not children:
                    failed_interfaces.append(intf.text)
            
            if interface_not_pattern:
                children = intf.re_search_children(interface_not_pattern)
                if children:
                    failed_interfaces.append(f'{intf.text}: {children[0].text}')
        
        if failed_interfaces:
            count = len(failed_interfaces)
            sample = ', '.join(failed_interfaces[:3])
            suffix = '...' if count > 3 else ''
            return ('FAIL', f'{self._get_icon("cross")} {count} interface(s) failed: {sample}{suffix}')
        else:
            return ('PASS', f'{self._get_icon("check")} {len(active_interfaces)} interface(s) configured correctly')
    
    def check_bgp_log_neighbor_changes_all_vrfs(self, check: Dict) -> Tuple[str, str]:
        """Check if BGP log-neighbor-changes is configured in all VRFs"""
        pattern = check.get('pattern', 'log-neighbor-changes')
        
        bgp_objs = self.parse.find_objects(r'^router bgp')
        
        if not bgp_objs:
            return ('FAIL', f'{self._get_icon("cross")} BGP not configured on this device')
        
        bgp_obj = bgp_objs[0]
        
        global_log_neighbor = bgp_obj.re_search_children(r'^\s+log-neighbor-changes')
        
        if not global_log_neighbor:
            return ('FAIL', f'{self._get_icon("cross")} log-neighbor-changes NOT configured in default/global BGP context')
        
        vrf_objs = bgp_obj.re_search_children(r'^\s+vrf\s+\S+')
        
        if not vrf_objs:
            return ('PASS', f'{self._get_icon("check")} log-neighbor-changes configured in default BGP VRF (no additional BGP VRFs found)')
        
        vrfs_missing_log = []
        vrfs_with_log = []
        
        for vrf_obj in vrf_objs:
            vrf_name = vrf_obj.text.strip().split()[1]
            vrf_log_neighbor = vrf_obj.re_search_children(r'^\s+log-neighbor-changes')
            
            if vrf_log_neighbor:
                vrfs_with_log.append(vrf_name)
            else:
                vrfs_missing_log.append(vrf_name)
        
        total_bgp_vrfs = len(vrf_objs)
        
        if vrfs_missing_log:
            missing_list = ', '.join(vrfs_missing_log[:5])
            if len(vrfs_missing_log) > 5:
                missing_list += f' (+{len(vrfs_missing_log) - 5} more)'
            
            return ('FAIL', 
                    f'{self._get_icon("cross")} log-neighbor-changes MISSING in {len(vrfs_missing_log)}/{total_bgp_vrfs} BGP VRF(s): {missing_list}')
        else:
            return ('PASS', 
                    f'{self._get_icon("check")} log-neighbor-changes configured in default and all {total_bgp_vrfs} BGP VRF(s)')
    
    def execute_check(self, check: Dict) -> Dict:
        """Execute a single compliance check"""
        check_type = check.get('check_type', 'unknown')
        
        check_methods = {
            'presence': self.check_presence,
            'absence': self.check_absence,
            'value': self.check_value,
            'value_range': self.check_value,
            'vty_lines': self.check_vty_lines,
            'console_line': self.check_console_line,
            'interface': self.check_interface,
            'complex': self.check_bgp_log_neighbor_changes_all_vrfs,
        }
        
        if check_type not in check_methods:
            status = 'ERROR'
            message = f'{self._get_icon("cross")} Unknown check type: {check_type}'
        else:
            try:
                status, message = check_methods[check_type](check)
            except Exception as e:
                status = 'ERROR'
                message = f'{self._get_icon("cross")} Check failed with error: {str(e)}'
                if self.verbose:
                    import traceback
                    print(f"\nERROR in check {check.get('id', 'unknown')}: {e}")
                    traceback.print_exc()
        
        severity = check.get('severity', 'MEDIUM')
        
        if 'scoring' in self.policy and 'weights' in self.policy['scoring']:
            weights = self.policy['scoring']['weights']
        else:
            weights = {'CRITICAL': 10, 'HIGH': 7, 'MEDIUM': 5, 'LOW': 3}
        
        weight = weights.get(severity, 5)
        
        if status == 'PASS':
            score = weight
            self.passed_count += 1
        elif status == 'FAIL':
            score = 0
            self.failed_count += 1
        elif status == 'WARN':
            score = weight // 2
            self.warning_count += 1
        elif status == 'INFO':
            score = weight
            self.info_count += 1
        else:
            score = 0
            self.error_count += 1
        
        self.total_score += score
        self.max_score += weight
        
        result = {
            'id': check.get('id', 'UNKNOWN'),
            'name': check.get('name', 'Unnamed Check'),
            'category': check.get('category', 'General'),
            'severity': severity,
            'status': status,
            'message': message,
            'remediation': check.get('remediation', 'No remediation guidance provided'),
            'reference': check.get('reference', 'No reference provided'),
            'score': score,
            'max_score': weight
        }
        
        return result
    
    def run_all_checks(self) -> List[Dict]:
        """Run all compliance checks from policy"""
        if not self.quiet:
            print(f"\n{'='*80}")
            print(f"Production Compliance Checker v2.6 (Multi-Config Support)")
            print(f"{'='*80}")
            print(f"Device:     {self.device_info['hostname']}")
            print(f"Config:     {Path(self.config_file).name}")
            print(f"Policy:     {self.policy['metadata']['policy_name']} v{self.policy['metadata']['version']}")
            print(f"Scan Time:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"{'='*80}\n")
        
        check_categories = []
        for key in self.policy.keys():
            if key not in ['metadata', 'scoring'] and isinstance(self.policy[key], list):
                check_categories.append((key, self.policy[key]))
        
        for category_key, checks in check_categories:
            category_name = category_key.replace('_', ' ').title()
            if not self.quiet:
                print(f"Running {category_name} checks ({len(checks)} checks)...")
            
            for check in checks:
                result = self.execute_check(check)
                self.results.append(result)
                
                if self.verbose:
                    status_icon = {
                        'PASS': f'{self._get_icon("check")} [PASS]', 
                        'FAIL': f'{self._get_icon("cross")} [FAIL]', 
                        'WARN': f'{self._get_icon("warning")} [WARN]', 
                        'INFO': f'{self._get_icon("INFO")} [INFO]', 
                        'ERROR': f'{self._get_icon("cross")} [ERROR]'
                    }
                    icon = status_icon.get(result['status'], '[?]')
                    print(f"  {icon} [{result['id']}] {result['name']}: {result['status']}")
        
        if not self.quiet:
            print(f"\n{'='*80}")
            print(f"Compliance scan completed")
            print(f"{'='*80}\n")
        
        return self.results
    
    def get_grade(self) -> str:
        """Calculate letter grade based on score"""
        if self.max_score == 0:
            return 'N/A'
        
        percentage = (self.total_score / self.max_score) * 100
        
        if 'scoring' in self.policy and 'thresholds' in self.policy['scoring']:
            thresholds = self.policy['scoring']['thresholds']
        else:
            thresholds = {'excellent': 90, 'good': 80, 'fair': 70, 'poor': 60}
        
        if percentage >= thresholds.get('excellent', 90):
            return 'A'
        elif percentage >= thresholds.get('good', 80):
            return 'B'
        elif percentage >= thresholds.get('fair', 70):
            return 'C'
        elif percentage >= thresholds.get('poor', 60):
            return 'D'
        else:
            return 'F'
    
    def _print_detailed_results(self, results: List[Dict]):
        """Print detailed results for a list of checks"""
        for result in results:
            print(f"\n[{result['id']}] {result['name']}")
            print(f"  Severity: {result['severity']}")
            print(f"  Status:   {result['status']}")
            print(f"  Message:  {result['message']}")
            if result['status'] == 'FAIL':
                print(f"  Remediation: {result['remediation'][:100]}...")
    
    def display_results(self):
        """Display comprehensive check results"""
        failed = [r for r in self.results if r['status'] == 'FAIL']
        warned = [r for r in self.results if r['status'] == 'WARN']
        errors = [r for r in self.results if r['status'] == 'ERROR']
        
        if errors:
            print(f"\n{'='*80}")
            print(f"{self._get_icon('cross')} CHECK ERRORS (Configuration Issues)")
            print(f"{'='*80}")
            self._print_detailed_results(errors)
        
        if failed:
            print(f"\n{'='*80}")
            print(f"{self._get_icon('cross')} FAILED CHECKS (Require Immediate Attention)")
            print(f"{'='*80}")
            self._print_detailed_results(failed)
        
        if warned:
            print(f"\n{'='*80}")
            print(f"{self._get_icon('warning')} WARNINGS (Recommended Improvements)")
            print(f"{'='*80}")
            self._print_detailed_results(warned)
        
        print(f"\n{'='*80}")
        print(f"{self._get_icon('chart')} COMPLIANCE SUMMARY")
        print(f"{'='*80}")
        
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        grade = self.get_grade()
        
        grade_status = {
            'A': f'{self._get_icon("excellent")} EXCELLENT',
            'B': f'{self._get_icon("good")} GOOD',
            'C': f'{self._get_icon("fair")} FAIR',
            'D': f'{self._get_icon("poor")} POOR',
            'F': f'{self._get_icon("failing")} FAILING'
        }
        grade_label = grade_status.get(grade, 'UNKNOWN')
        
        print(f"\nOverall Score: {self.total_score}/{self.max_score} ({percentage:.1f}%)")
        print(f"Final Grade:   {grade} ({grade_label})")
        
        print(f"\n{'Status':<20} {'Count':<10} {'Percentage'}")
        print(f"{'-'*50}")
        
        total_checks = len(self.results)
        if total_checks > 0:
            pass_icon = f'{self._get_icon("check")} [PASS] Passed'
            fail_icon = f'{self._get_icon("cross")} [FAIL] Failed'
            warn_icon = f'{self._get_icon("warning")} [WARN] Warnings'
            error_icon = f'{self._get_icon("cross")} [ERROR] Errors'
            
            print(f"{pass_icon:<30} {self.passed_count:<10} {(self.passed_count/total_checks*100):.1f}%")
            print(f"{fail_icon:<30} {self.failed_count:<10} {(self.failed_count/total_checks*100):.1f}%")
            print(f"{warn_icon:<30} {self.warning_count:<10} {(self.warning_count/total_checks*100):.1f}%")
            print(f"{error_icon:<30} {self.error_count:<10} {(self.error_count/total_checks*100):.1f}%")
    
    def export_json(self, output_file: str = None):
        """Export results to JSON file"""
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        
        report = {
            'metadata': {
                'scanner_version': '2.6',
                'scan_timestamp': datetime.now().isoformat(),
                'config_file': self.config_file,
                'policy': {
                    'name': self.policy['metadata']['policy_name'],
                    'version': self.policy['metadata']['version']
                }
            },
            'device_info': self.device_info,
            'summary': {
                'total_checks': len(self.results),
                'passed_count': self.passed_count,
                'failed_count': self.failed_count,
                'warning_count': self.warning_count,
                'error_count': self.error_count,
                'total_score': self.total_score,
                'max_score': self.max_score,
                'percentage': round(percentage, 2),
                'grade': self.get_grade()
            },
            'results': [
                {
                    'id': r['id'],
                    'name': self._strip_emojis(r['name']),
                    'category': r['category'],
                    'severity': r['severity'],
                    'status': r['status'],
                    'message': self._strip_emojis(r['message']),
                    'score': r['score'],
                    'max_score': r['max_score'],
                    'remediation': r['remediation'],
                    'reference': r['reference']
                }
                for r in self.results
            ]
        }
        
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2)
            if not self.quiet:
                print(f"{self._get_icon('check')} [SUCCESS] JSON report exported to: {output_file}")
        
        return report
    
    def export_csv(self, output_file: str):
        """Export results to CSV file"""
        fieldnames = ['id', 'name', 'category', 'severity', 'status', 
                     'message', 'score', 'max_score', 'remediation', 'reference']
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            
            writer.writeheader()
            for result in self.results:
                clean_row = {
                    'id': result['id'],
                    'name': self._strip_emojis(result['name']),
                    'category': result['category'],
                    'severity': result['severity'],
                    'status': result['status'],
                    'message': self._strip_emojis(result['message']),
                    'score': result['score'],
                    'max_score': result['max_score'],
                    'remediation': result['remediation'],
                    'reference': result['reference']
                }
                writer.writerow(clean_row)
        
        if not self.quiet:
            print(f"{self._get_icon('check')} [SUCCESS] CSV report exported to: {output_file}")
    
    def export_to_splunk(self, exporter: 'SplunkHECExporter', include_passed: bool = True) -> bool:
        """Export compliance results to Splunk via HEC"""
        success = exporter.send_compliance_results(
            self,
            include_summary=True,
            include_passed=include_passed
        )
        
        stats = exporter.get_statistics()
        
        if success and not self.quiet:
            print(f"{self._get_icon('check')} [SUCCESS] Sent {stats['events_sent']} events to Splunk HEC")
        elif not success:
            print(f"{self._get_icon('cross')} [ERROR] Splunk HEC export had {stats['events_failed']} failures")
        
        return success
    
    def export_to_syslog(self, sender: 'SyslogSender', include_passed: bool = True) -> bool:
        """Export compliance results to Splunk via Syslog"""
        success = sender.send_compliance_results(
            self,
            include_summary=True,
            include_passed=include_passed
        )
        
        stats = sender.get_statistics()
        
        if success and not self.quiet:
            print(f"{self._get_icon('check')} [SUCCESS] Sent {stats['events_sent']} events to syslog")
        elif not success:
            print(f"{self._get_icon('cross')} [ERROR] Syslog export had {stats['events_failed']} failures")
        
        return success
    
    def get_device_result(self) -> DeviceResult:
        """Get a DeviceResult object for this checker"""
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        
        return DeviceResult(
            config_file=self.config_file,
            hostname=self.device_info['hostname'],
            results=self.results,
            passed_count=self.passed_count,
            failed_count=self.failed_count,
            warning_count=self.warning_count,
            error_count=self.error_count,
            total_score=self.total_score,
            max_score=self.max_score,
            grade=self.get_grade(),
            percentage=percentage,
            scan_time=datetime.now().isoformat()
        )


class MultiDeviceComplianceRunner:
    """Runner for processing multiple device configurations"""
    
    @staticmethod
    def _strip_emojis(text: str) -> str:
        """Remove emoji characters from text for structured outputs"""
        emoji_map = {
            '✅': '[PASS]', '❌': '[FAIL]', '⚠️': '[WARN]', 'ℹ️': '[INFO]',
            '🌟': '', '💥': '', '📊': '', '🔍': '', '📤': ''
        }
        result = text
        for emoji, replacement in emoji_map.items():
            result = result.replace(emoji, replacement)
        
        emoji_pattern = re.compile("["
            u"\U0001F600-\U0001F64F" u"\U0001F300-\U0001F5FF"
            u"\U0001F680-\U0001F6FF" u"\U0001F1E0-\U0001F1FF"
            u"\U00002700-\U000027BF" u"\U0000FE00-\U0000FE0F"
            u"\U0001F900-\U0001F9FF" "]+", flags=re.UNICODE)
        result = emoji_pattern.sub('', result)
        return ' '.join(result.split()).strip()
    
    def _get_icon(self, status: str) -> str:
        """Get status icon based on no_emoji setting"""
        if self.no_emoji:
            icons = {
                'check': '[OK]', 'cross': '[X]', 'warning': '[!]',
                'search': '[SCAN]', 'chart': '[STATS]'
            }
        else:
            icons = {
                'check': '✅', 'cross': '❌', 'warning': '⚠️',
                'search': '🔍', 'chart': '📊'
            }
        return icons.get(status, status)
    
    def __init__(self, policy_file: str = None, verbose: bool = False, 
                 parallel: int = 1, quiet_devices: bool = True, no_emoji: bool = False):
        """
        Initialize multi-device runner
        
        Args:
            policy_file: Path to YAML policy template
            verbose: Enable verbose output
            parallel: Number of parallel workers (1 = sequential)
            quiet_devices: Suppress per-device output during scanning
            no_emoji: Disable emoji characters for Windows compatibility
        """
        self.policy_file = policy_file
        self.verbose = verbose
        self.parallel = parallel
        self.quiet_devices = quiet_devices
        self.no_emoji = no_emoji
        self.aggregated = AggregatedResults()
    
    def collect_config_files(self, 
                             config_files: List[str] = None,
                             config_dir: str = None,
                             glob_pattern: str = None) -> List[str]:
        """
        Collect configuration files from various input methods
        
        Prioritization Logic:
        - Prefers .full_cfg over .cfg files (e.g., ARAAR031.full_cfg over ARAAR031.cfg)
        - If both ARAAR031.cfg and ARAAR031.full_cfg exist, only includes .full_cfg
        - This ensures complete configuration data (full_cfg contains IP ACLs, etc.)
        
        Args:
            config_files: Direct list of config file paths
            config_dir: Directory to scan for config files
            glob_pattern: Glob pattern to match config files
            
        Returns:
            List of absolute file paths (with .full_cfg preferred over .cfg)
        """
        files = []
        
        # Add directly specified files
        if config_files:
            for f in config_files:
                if os.path.isfile(f):
                    files.append(os.path.abspath(f))
                else:
                    warning_icon = "[!]" if self.no_emoji else "⚠️"
                    print(f"{warning_icon}  Warning: File not found: {f}")
        
        # Scan directory
        if config_dir:
            if os.path.isdir(config_dir):
                # Config file extensions - .full_cfg has priority
                extensions = ['*.full_cfg', '*.txt', '*.cfg', '*.conf', '*.config']
                for ext in extensions:
                    pattern = os.path.join(config_dir, ext)
                    files.extend(glob.glob(pattern))
            else:
                warning_icon = "[!]" if self.no_emoji else "⚠️"
                print(f"{warning_icon}  Warning: Directory not found: {config_dir}")
        
        # Apply glob pattern
        if glob_pattern:
            files.extend(glob.glob(glob_pattern))
        
        # Remove duplicates and sort
        files = sorted(set(files))
        
        # Filter out .cfg files if corresponding .full_cfg exists
        files = self._filter_prefer_full_cfg(files)
        
        return files
    
    def _filter_prefer_full_cfg(self, files: List[str]) -> List[str]:
        """
        Filter file list to prefer .full_cfg over .cfg files.
        
        If both ARAAR031.cfg and ARAAR031.full_cfg exist, only keep .full_cfg
        
        Args:
            files: List of config file paths
            
        Returns:
            Filtered list with .full_cfg preferred over .cfg
        """
        # Build a mapping of base names to files
        file_map = {}
        
        for filepath in files:
            # Get the base name without extension
            basename = os.path.basename(filepath)
            
            # Determine the device name (remove extension)
            if basename.endswith('.full_cfg'):
                device_name = basename[:-9]  # Remove '.full_cfg'
                file_type = 'full_cfg'
            elif basename.endswith('.cfg'):
                device_name = basename[:-4]  # Remove '.cfg'
                file_type = 'cfg'
            elif basename.endswith('.txt'):
                device_name = basename[:-4]  # Remove '.txt'
                file_type = 'txt'
            elif basename.endswith('.conf'):
                device_name = basename[:-5]  # Remove '.conf'
                file_type = 'conf'
            elif basename.endswith('.config'):
                device_name = basename[:-7]  # Remove '.config'
                file_type = 'config'
            else:
                # Unknown extension, keep it
                device_name = basename
                file_type = 'other'
            
            # Store in map with priority: full_cfg > txt > conf > config > cfg > other
            priority = {
                'full_cfg': 1,
                'txt': 2,
                'conf': 3,
                'config': 4,
                'cfg': 5,
                'other': 6
            }
            
            if device_name not in file_map:
                file_map[device_name] = (filepath, priority[file_type])
            else:
                # Keep the file with higher priority (lower number)
                existing_priority = file_map[device_name][1]
                if priority[file_type] < existing_priority:
                    file_map[device_name] = (filepath, priority[file_type])
        
        # Extract the preferred files
        preferred_files = [filepath for filepath, _ in file_map.values()]
        
        return sorted(preferred_files)
    
    def scan_single_device(self, config_file: str) -> DeviceResult:
        """
        Scan a single device configuration
        
        Args:
            config_file: Path to configuration file
            
        Returns:
            DeviceResult object
        """
        try:
            checker = ProductionComplianceChecker(
                config_file=config_file,
                policy_file=self.policy_file,
                verbose=self.verbose,
                quiet=self.quiet_devices,
                no_emoji=self.no_emoji
            )
            checker.run_all_checks()
            return checker.get_device_result()
            
        except Exception as e:
            # Return a failed result
            return DeviceResult(
                config_file=config_file,
                hostname=Path(config_file).stem,
                results=[],
                passed_count=0,
                failed_count=0,
                warning_count=0,
                error_count=0,
                total_score=0,
                max_score=0,
                grade='N/A',
                percentage=0.0,
                scan_time=datetime.now().isoformat(),
                success=False,
                error_message=str(e)
            )
    
    def run_all_scans(self, config_files: List[str]) -> AggregatedResults:
        """
        Run compliance scans on all config files
        
        Args:
            config_files: List of configuration file paths
            
        Returns:
            AggregatedResults object
        """
        total = len(config_files)
        
        print(f"\n{'='*80}")
        print(f"{self._get_icon('search')} NX-OS Multi-Device Compliance Scanner v2.6")
        print(f"{'='*80}")
        print(f"Devices to scan: {total}")
        print(f"Parallel workers: {self.parallel}")
        print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Show file preference info if verbose
        if self.verbose and total > 0:
            print(f"\nFile Selection Summary:")
            full_cfg_count = sum(1 for f in config_files if f.endswith('.full_cfg'))
            cfg_count = sum(1 for f in config_files if f.endswith('.cfg'))
            other_count = total - full_cfg_count - cfg_count
            
            if full_cfg_count > 0:
                print(f"  - .full_cfg files: {full_cfg_count} (preferred - contains complete config)")
            if cfg_count > 0:
                print(f"  - .cfg files: {cfg_count}")
            if other_count > 0:
                print(f"  - Other files: {other_count}")
        
        print(f"{'='*80}\n")
        
        if self.parallel > 1:
            # Parallel execution
            with ThreadPoolExecutor(max_workers=self.parallel) as executor:
                futures = {
                    executor.submit(self.scan_single_device, f): f 
                    for f in config_files
                }
                
                completed = 0
                for future in as_completed(futures):
                    config_file = futures[future]
                    completed += 1
                    
                    try:
                        result = future.result()
                        self.aggregated.add_result(result)
                        
                        status = self._get_icon('check') if result.success else self._get_icon('cross')
                        grade_str = f"Grade: {result.grade}" if result.success else f"Error: {result.error_message[:50]}"
                        print(f"  [{completed}/{total}] {status} {result.hostname}: {grade_str}")
                        
                    except Exception as e:
                        print(f"  [{completed}/{total}] {self._get_icon('cross')} {Path(config_file).stem}: Exception: {e}")
        else:
            # Sequential execution
            for i, config_file in enumerate(config_files, 1):
                result = self.scan_single_device(config_file)
                self.aggregated.add_result(result)
                
                status = self._get_icon('check') if result.success else self._get_icon('cross')
                grade_str = f"Grade: {result.grade}" if result.success else f"Error: {result.error_message[:50]}"
                print(f"  [{i}/{total}] {status} {result.hostname}: {grade_str}")
        
        return self.aggregated
    
    def display_summary(self):
        """Display aggregated summary across all devices"""
        agg = self.aggregated
        
        print(f"\n{'='*80}")
        print(f"{self._get_icon('chart')} MULTI-DEVICE COMPLIANCE SUMMARY")
        print(f"{'='*80}")
        
        print(f"\n{'Device Statistics':-^60}")
        print(f"  Total Devices Scanned:   {agg.total_devices}")
        print(f"  Successful Scans:        {agg.successful_scans}")
        print(f"  Failed Scans:            {agg.failed_scans}")
        
        if agg.successful_scans > 0:
            print(f"\n{'Aggregate Compliance':-^60}")
            print(f"  Total Checks Run:        {agg.total_checks_run}")
            print(f"  Total Passed:            {agg.total_passed}")
            print(f"  Total Failed:            {agg.total_failed}")
            print(f"  Total Warnings:          {agg.total_warnings}")
            print(f"  Overall Score:           {agg.total_score}/{agg.total_max_score} ({agg.overall_percentage:.1f}%)")
            print(f"  Overall Grade:           {agg.overall_grade}")
            
            print(f"\n{'Grade Distribution':-^60}")
            for grade in ['A', 'B', 'C', 'D', 'F']:
                count = agg.grade_distribution.get(grade, 0)
                bar = '█' * count + '░' * (agg.successful_scans - count)
                print(f"  Grade {grade}: {count:3d} devices  [{bar[:20]}]")
            
            if agg.non_compliant_devices:
                warning_title = f'{self._get_icon("warning")} Non-Compliant Devices (Grade D/F)'
                print(f"\n{warning_title:-^60}")
                for hostname in agg.non_compliant_devices[:10]:
                    # Find the device result
                    for dr in agg.device_results:
                        if dr.hostname == hostname:
                            print(f"  {self._get_icon('cross')} {hostname}: Grade {dr.grade} ({dr.percentage:.1f}%)")
                            break
                if len(agg.non_compliant_devices) > 10:
                    print(f"  ... and {len(agg.non_compliant_devices) - 10} more")
        
        print(f"\n{'='*80}")
        print(f"Scan completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*80}\n")
    
    def export_json(self, output_file: str):
        """Export aggregated results to JSON"""
        agg = self.aggregated
        
        report = {
            'metadata': {
                'scanner_version': '2.6',
                'scan_timestamp': datetime.now().isoformat(),
                'total_devices': agg.total_devices
            },
            'summary': {
                'successful_scans': agg.successful_scans,
                'failed_scans': agg.failed_scans,
                'total_checks_run': agg.total_checks_run,
                'total_passed': agg.total_passed,
                'total_failed': agg.total_failed,
                'total_warnings': agg.total_warnings,
                'total_score': agg.total_score,
                'total_max_score': agg.total_max_score,
                'overall_percentage': round(agg.overall_percentage, 2),
                'overall_grade': agg.overall_grade,
                'grade_distribution': agg.grade_distribution,
                'compliant_devices': agg.compliant_devices,
                'non_compliant_devices': agg.non_compliant_devices
            },
            'devices': [
                {
                    'hostname': dr.hostname,
                    'config_file': dr.config_file,
                    'success': dr.success,
                    'grade': dr.grade,
                    'percentage': round(dr.percentage, 2),
                    'passed_count': dr.passed_count,
                    'failed_count': dr.failed_count,
                    'warning_count': dr.warning_count,
                    'total_score': dr.total_score,
                    'max_score': dr.max_score,
                    'scan_time': dr.scan_time,
                    'error_message': dr.error_message if not dr.success else None
                }
                for dr in agg.device_results
            ]
        }
        
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"{self._get_icon('check')} [SUCCESS] Aggregated JSON report exported to: {output_file}")
    
    def export_csv(self, output_file: str):
        """Export aggregated results to CSV"""
        fieldnames = ['hostname', 'config_file', 'success', 'grade', 'percentage',
                     'passed_count', 'failed_count', 'warning_count', 
                     'total_score', 'max_score', 'scan_time', 'error_message']
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for dr in self.aggregated.device_results:
                writer.writerow({
                    'hostname': dr.hostname,
                    'config_file': dr.config_file,
                    'success': dr.success,
                    'grade': dr.grade,
                    'percentage': round(dr.percentage, 2),
                    'passed_count': dr.passed_count,
                    'failed_count': dr.failed_count,
                    'warning_count': dr.warning_count,
                    'total_score': dr.total_score,
                    'max_score': dr.max_score,
                    'scan_time': dr.scan_time,
                    'error_message': dr.error_message if not dr.success else ''
                })
        
        print(f"{self._get_icon('check')} [SUCCESS] Aggregated CSV report exported to: {output_file}")
    
    def export_detailed_csv(self, output_file: str):
        """Export detailed per-check results for all devices to CSV"""
        fieldnames = ['hostname', 'check_id', 'check_name', 'category', 'severity', 
                     'status', 'message', 'score', 'max_score']
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for dr in self.aggregated.device_results:
                if dr.success:
                    for result in dr.results:
                        writer.writerow({
                            'hostname': dr.hostname,
                            'check_id': result['id'],
                            'check_name': self._strip_emojis(result['name']),
                            'category': result['category'],
                            'severity': result['severity'],
                            'status': result['status'],
                            'message': self._strip_emojis(result['message']),
                            'score': result['score'],
                            'max_score': result['max_score']
                        })
        
        print(f"{self._get_icon('check')} [SUCCESS] Detailed CSV report exported to: {output_file}")


def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='NX-OS Compliance Checker v2.6 with Multi-Config Support',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Single config file (backward compatible)
  python %(prog)s config.txt
  
  # Multiple config files
  python %(prog)s config1.txt config2.txt config3.txt
  
  # Scan all configs in a directory
  python %(prog)s --config-dir /path/to/configs/
  
  # Use glob pattern
  python %(prog)s --glob "/configs/switch*.txt"
  
  # Parallel scanning (4 workers)
  python %(prog)s --config-dir /configs/ --parallel 4
  
  # Combined: directory + extra files
  python %(prog)s extra.txt --config-dir /configs/ --parallel 4
  
  # Export aggregated results
  python %(prog)s --config-dir /configs/ --format json --output results.json
  
  # Detailed per-check export
  python %(prog)s --config-dir /configs/ --detailed-csv detailed_results.csv
  
  # Send all results to Splunk
  python %(prog)s --config-dir /configs/ \\
      --splunk-url https://splunk.example.com:8088 \\
      --splunk-token your-hec-token
        """
    )
    
    # Input options - config files can be optional if using --config-dir or --glob
    parser.add_argument('config_files', nargs='*', help='Device configuration file(s)')
    parser.add_argument('--config-dir', help='Directory containing config files to scan')
    parser.add_argument('--glob', help='Glob pattern for config files (e.g., "/path/*.txt")')
    
    # Processing options
    parser.add_argument('--parallel', type=int, default=1, 
                       help='Number of parallel workers (default: 1 = sequential)')
    parser.add_argument('--policy', help='YAML policy template file', default=None)
    parser.add_argument('--verbose', action='store_true', help='Enable verbose output')
    parser.add_argument('--no-emoji', action='store_true', 
                       help='Disable emoji characters (fixes Windows encoding issues)')
    
    # Output options
    parser.add_argument('--format', choices=['console', 'json', 'csv'], 
                       default='console', help='Output format')
    parser.add_argument('--output', help='Output file path for aggregated results')
    parser.add_argument('--detailed-csv', help='Export detailed per-check results to CSV')
    parser.add_argument('--per-device-json', help='Directory to save per-device JSON reports')
    
    # Add Splunk HEC arguments if module is available
    if SPLUNK_AVAILABLE:
        add_splunk_arguments(parser)
    
    # Add Syslog arguments if module is available
    if SYSLOG_AVAILABLE:
        add_syslog_arguments(parser)
    
    # Add CyberArk arguments if module is available
    if CYBERARK_AVAILABLE:
        add_cyberark_arguments(parser)
    
    args = parser.parse_args()
    
    # Handle CyberArk token retrieval if configured
    if CYBERARK_AVAILABLE and hasattr(args, 'cyberark_method') and args.cyberark_method:
        secure_icon = "🔐" if not args.no_emoji else "[SECURE]"
        print(f"\n{secure_icon} Retrieving Splunk HEC token from CyberArk...")
        
        success, token, error = retrieve_splunk_token_from_cyberark(args)
        
        if success:
            # Override the splunk_token argument with CyberArk token
            args.splunk_token = token
            success_icon = "✅" if not args.no_emoji else "[OK]"
            print(f"{success_icon} Successfully retrieved token from CyberArk")
            print(f"   Token length: {len(token)} characters")
        else:
            error_icon = "❌" if not args.no_emoji else "[ERROR]"
            print(f"{error_icon} Failed to retrieve token from CyberArk")
            print(f"   Error: {error}")
            
            # If --splunk-token was not provided as fallback, exit
            if not getattr(args, 'splunk_token', None):
                print(f"\n{error_icon} No fallback token provided. Exiting.")
                sys.exit(1)
            else:
                warning_icon = "⚠️" if not args.no_emoji else "[WARN]"
                print(f"{warning_icon} Using fallback token from --splunk-token argument")
    
    # Collect all config files from various sources
    runner = MultiDeviceComplianceRunner(
        policy_file=args.policy,
        verbose=args.verbose,
        parallel=args.parallel,
        no_emoji=args.no_emoji
    )
    
    config_files = runner.collect_config_files(
        config_files=args.config_files if args.config_files else None,
        config_dir=args.config_dir,
        glob_pattern=args.glob
    )
    
    if not config_files:
        print("[ERROR] No configuration files found. Provide files, --config-dir, or --glob." if args.no_emoji else "❌ [ERROR] No configuration files found. Provide files, --config-dir, or --glob.")
        parser.print_help()
        sys.exit(1)
    
    # Special case: single file - use original behavior for backward compatibility
    if len(config_files) == 1 and not args.config_dir and not args.glob:
        try:
            checker = ProductionComplianceChecker(
                config_files[0], args.policy, args.verbose, quiet=False, no_emoji=args.no_emoji
            )
            checker.run_all_checks()
            checker.display_results()
            
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            base_name = Path(config_files[0]).stem
            
            if args.format == 'json':
                output_file = args.output or f"{base_name}_compliance_{timestamp}.json"
                checker.export_json(output_file)
            elif args.format == 'csv':
                output_file = args.output or f"{base_name}_compliance_{timestamp}.csv"
                checker.export_csv(output_file)
            
            # Splunk HEC export
            if SPLUNK_AVAILABLE and getattr(args, 'splunk_url', None):
                exporter = create_exporter_from_args(args)
                include_passed = not getattr(args, 'splunk_skip_passed', False)
                checker.export_to_splunk(exporter, include_passed=include_passed)
            
            # Syslog export
            if SYSLOG_AVAILABLE and getattr(args, 'syslog_host', None):
                sender = create_syslog_sender_from_args(args)
                include_passed = not getattr(args, 'syslog_skip_passed', False)
                checker.export_to_syslog(sender, include_passed=include_passed)
                sender.close()
            
            sys.exit(1 if checker.failed_count > 0 else 0)
            
        except Exception as e:
            error_icon = "[X]" if args.no_emoji else "❌"
            print(f"{error_icon} [ERROR] {e}")
            if args.verbose:
                import traceback
                traceback.print_exc()
            sys.exit(2)
    
    # Multi-file processing
    try:
        aggregated = runner.run_all_scans(config_files)
        runner.display_summary()
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # Export aggregated results
        if args.format == 'json':
            output_file = args.output or f"compliance_aggregate_{timestamp}.json"
            runner.export_json(output_file)
        elif args.format == 'csv':
            output_file = args.output or f"compliance_aggregate_{timestamp}.csv"
            runner.export_csv(output_file)
        
        # Export detailed CSV if requested
        if args.detailed_csv:
            runner.export_detailed_csv(args.detailed_csv)
        
        # Export per-device JSON if requested
        if args.per_device_json:
            os.makedirs(args.per_device_json, exist_ok=True)
            for dr in aggregated.device_results:
                if dr.success:
                    output_path = os.path.join(
                        args.per_device_json, 
                        f"{dr.hostname}_compliance_{timestamp}.json"
                    )
                    # Create a mini-checker to export
                    report = {
                        'hostname': dr.hostname,
                        'grade': dr.grade,
                        'percentage': dr.percentage,
                        'results': dr.results
                    }
                    with open(output_path, 'w') as f:
                        json.dump(report, f, indent=2)
            success_icon = "[OK]" if args.no_emoji else "✅"
            print(f"{success_icon} [SUCCESS] Per-device JSON reports saved to: {args.per_device_json}")
        
        # Splunk export for all devices
        if SPLUNK_AVAILABLE and getattr(args, 'splunk_url', None):
            exporter = create_exporter_from_args(args)
            include_passed = not getattr(args, 'splunk_skip_passed', False)
            
            upload_icon = "[UPLOAD]" if args.no_emoji else "📤"
            print(f"\n{upload_icon} Sending results to Splunk HEC...")
            for dr in aggregated.device_results:
                if dr.success:
                    # Create a temporary checker-like object for the exporter
                    class DeviceCheckerProxy:
                        def __init__(self, device_result: DeviceResult, policy: dict):
                            self.device_info = {'hostname': device_result.hostname}
                            self.results = device_result.results
                            self.total_score = device_result.total_score
                            self.max_score = device_result.max_score
                            self.passed_count = device_result.passed_count
                            self.failed_count = device_result.failed_count
                            self.warning_count = device_result.warning_count
                            self.error_count = device_result.error_count
                            self.policy = policy
                        
                        def get_grade(self):
                            return dr.grade
                    
                    # Load policy for metadata
                    policy_file = args.policy or Path(__file__).parent / "nxos_compliance_policy_v2_5.yaml"
                    with open(policy_file, 'r') as f:
                        policy = yaml.safe_load(f)
                    
                    proxy = DeviceCheckerProxy(dr, policy)
                    exporter.send_compliance_results(proxy, include_summary=True, include_passed=include_passed)
            
            stats = exporter.get_statistics()
            success_icon = "[OK]" if args.no_emoji else "✅"
            print(f"{success_icon} [SUCCESS] Sent {stats['events_sent']} total events to Splunk HEC")
        
        # Syslog export for all devices
        if SYSLOG_AVAILABLE and getattr(args, 'syslog_host', None):
            sender = create_syslog_sender_from_args(args)
            include_passed = not getattr(args, 'syslog_skip_passed', False)
            
            upload_icon = "[UPLOAD]" if args.no_emoji else "📤"
            print(f"\n{upload_icon} Sending results to syslog...")
            for dr in aggregated.device_results:
                if dr.success:
                    # Create a temporary checker-like object for the sender
                    class DeviceCheckerProxy:
                        def __init__(self, device_result: DeviceResult, policy: dict):
                            self.device_info = {'hostname': device_result.hostname}
                            self.results = device_result.results
                            self.total_score = device_result.total_score
                            self.max_score = device_result.max_score
                            self.passed_count = device_result.passed_count
                            self.failed_count = device_result.failed_count
                            self.warning_count = device_result.warning_count
                            self.error_count = device_result.error_count
                            self.policy = policy
                        
                        def get_grade(self):
                            return dr.grade
                    
                    # Load policy for metadata
                    policy_file = args.policy or Path(__file__).parent / "nxos_compliance_policy_v2_5.yaml"
                    with open(policy_file, 'r') as f:
                        policy = yaml.safe_load(f)
                    
                    proxy = DeviceCheckerProxy(dr, policy)
                    sender.send_compliance_results(proxy, include_summary=True, include_passed=include_passed)
            
            stats = sender.get_statistics()
            success_icon = "[OK]" if args.no_emoji else "✅"
            print(f"{success_icon} [SUCCESS] Sent {stats['events_sent']} total events to syslog")
            sender.close()
        
        # Exit code based on compliance
        if aggregated.failed_scans > 0 or len(aggregated.non_compliant_devices) > 0:
            sys.exit(1)
        else:
            sys.exit(0)
            
    except Exception as e:
        fatal_icon = "[!!]" if args.no_emoji else "💥"
        print(f"{fatal_icon} [FATAL ERROR] {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(2)


if __name__ == '__main__':
    main()

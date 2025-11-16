"""
Threat intelligence and IP reputation checking.
"""

from typing import Dict, Any, List, Optional, Set
from collections import defaultdict
import re


class ThreatIntelligence:
    """
    Threat intelligence and IP reputation management.
    """

    def __init__(self):
        """Initialize threat intelligence."""
        self.blacklist: Set[str] = set()
        self.whitelist: Set[str] = set()
        self.suspicious_ips: Dict[str, Dict[str, Any]] = {}
        self.threat_indicators = defaultdict(list)

        # Initialize with common malicious patterns
        self._load_default_indicators()

    def _load_default_indicators(self) -> None:
        """Load default threat indicators."""
        # Common private/reserved IP ranges (should not appear on Internet)
        self.private_ranges = [
            '10.0.0.0/8',
            '172.16.0.0/12',
            '192.168.0.0/16',
            '169.254.0.0/16',  # Link-local
            '127.0.0.0/8',  # Loopback
        ]

        # Common malicious user agents
        self.malicious_user_agents = [
            'sqlmap', 'nikto', 'nmap', 'masscan', 'metasploit',
            'burpsuite', 'w3af', 'acunetix', 'nessus'
        ]

    def add_to_blacklist(self, ip: str, reason: str = '') -> None:
        """
        Add IP to blacklist.

        Args:
            ip: IP address to blacklist
            reason: Reason for blacklisting
        """
        self.blacklist.add(ip)
        if reason:
            self.suspicious_ips[ip] = {
                'status': 'blacklisted',
                'reason': reason,
            }

    def add_to_whitelist(self, ip: str) -> None:
        """Add IP to whitelist."""
        self.whitelist.add(ip)
        if ip in self.blacklist:
            self.blacklist.remove(ip)

    def is_blacklisted(self, ip: str) -> bool:
        """Check if IP is blacklisted."""
        return ip in self.blacklist

    def is_whitelisted(self, ip: str) -> bool:
        """Check if IP is whitelisted."""
        return ip in self.whitelist

    def check_ip_reputation(self, ip: str) -> Dict[str, Any]:
        """
        Check IP reputation.

        Args:
            ip: IP address to check

        Returns:
            Dictionary with reputation information
        """
        reputation = {
            'ip': ip,
            'is_blacklisted': self.is_blacklisted(ip),
            'is_whitelisted': self.is_whitelisted(ip),
            'is_private': self._is_private_ip(ip),
            'threat_score': 0,
            'indicators': [],
        }

        if reputation['is_blacklisted']:
            reputation['threat_score'] = 100
            reputation['indicators'].append('IP is blacklisted')

        if reputation['is_whitelisted']:
            reputation['threat_score'] = 0
            return reputation

        # Check for private IP in public context
        if reputation['is_private']:
            reputation['threat_score'] += 30
            reputation['indicators'].append('Private IP address')

        # Check suspicious IPs database
        if ip in self.suspicious_ips:
            reputation['threat_score'] += 50
            reputation['indicators'].append(self.suspicious_ips[ip].get('reason', 'Marked as suspicious'))

        return reputation

    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range."""
        try:
            # Simple check for common private ranges
            parts = ip.split('.')
            if len(parts) != 4:
                return False

            first_octet = int(parts[0])
            second_octet = int(parts[1])

            # Check common private ranges
            if first_octet == 10:
                return True
            elif first_octet == 172 and 16 <= second_octet <= 31:
                return True
            elif first_octet == 192 and second_octet == 168:
                return True
            elif first_octet == 127:  # Loopback
                return True
            elif first_octet == 169 and second_octet == 254:  # Link-local
                return True

            return False
        except:
            return False

    def analyze_user_agent(self, user_agent: str) -> Dict[str, Any]:
        """
        Analyze HTTP User-Agent for malicious patterns.

        Args:
            user_agent: User-Agent string

        Returns:
            Analysis results
        """
        analysis = {
            'user_agent': user_agent,
            'is_malicious': False,
            'threat_score': 0,
            'indicators': [],
        }

        user_agent_lower = user_agent.lower()

        # Check against known malicious user agents
        for malicious_agent in self.malicious_user_agents:
            if malicious_agent in user_agent_lower:
                analysis['is_malicious'] = True
                analysis['threat_score'] = 90
                analysis['indicators'].append(f'Known malicious tool: {malicious_agent}')
                break

        # Check for suspicious patterns
        if len(user_agent) < 10:
            analysis['threat_score'] += 20
            analysis['indicators'].append('Unusually short User-Agent')

        if not any(browser in user_agent_lower for browser in ['mozilla', 'chrome', 'safari', 'edge', 'firefox']):
            analysis['threat_score'] += 10
            analysis['indicators'].append('Non-standard User-Agent')

        return analysis

    def analyze_url(self, url: str) -> Dict[str, Any]:
        """
        Analyze URL for suspicious patterns.

        Args:
            url: URL to analyze

        Returns:
            Analysis results
        """
        analysis = {
            'url': url,
            'is_suspicious': False,
            'threat_score': 0,
            'indicators': [],
        }

        url_lower = url.lower()

        # Check for common attack patterns
        suspicious_patterns = {
            r'(\.\./|\.\.\\)': 'Directory traversal',
            r'(union.*select|select.*from)': 'SQL injection',
            r'(<script|javascript:)': 'XSS attempt',
            r'(cmd\.exe|/bin/bash|/bin/sh)': 'Command injection',
            r'(eval\(|exec\()': 'Code execution',
            r'(\.\.%2f|\.\.%5c)': 'Encoded traversal',
            r'(%00|null|\\x00)': 'Null byte injection',
        }

        for pattern, description in suspicious_patterns.items():
            if re.search(pattern, url_lower):
                analysis['is_suspicious'] = True
                analysis['threat_score'] = 80
                analysis['indicators'].append(description)

        # Check for excessively long URLs (common in attacks)
        if len(url) > 500:
            analysis['threat_score'] += 20
            analysis['indicators'].append('Excessively long URL')

        # Check for excessive parameters
        if url.count('=') > 10:
            analysis['threat_score'] += 15
            analysis['indicators'].append('Excessive parameters')

        return analysis

    def load_blacklist_from_file(self, filepath: str) -> int:
        """
        Load blacklist from file.

        Args:
            filepath: Path to file with IP addresses (one per line)

        Returns:
            Number of IPs loaded
        """
        count = 0
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        self.add_to_blacklist(line, 'Loaded from blacklist file')
                        count += 1
        except FileNotFoundError:
            pass

        return count

    def get_statistics(self) -> Dict[str, Any]:
        """Get threat intelligence statistics."""
        return {
            'blacklisted_ips': len(self.blacklist),
            'whitelisted_ips': len(self.whitelist),
            'suspicious_ips': len(self.suspicious_ips),
            'threat_indicators': len(self.threat_indicators),
        }

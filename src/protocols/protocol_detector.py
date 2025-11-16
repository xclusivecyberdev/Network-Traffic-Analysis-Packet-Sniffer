"""
Protocol detection and routing.
"""

from scapy.all import Packet, TCP, UDP
from typing import Dict, Any, Optional
from .http_analyzer import HTTPAnalyzer
from .dns_analyzer import DNSAnalyzer
from .ftp_analyzer import FTPAnalyzer
from .ssh_analyzer import SSHAnalyzer


class ProtocolDetector:
    """
    Detects protocols and routes packets to appropriate analyzers.
    """

    def __init__(self):
        """Initialize protocol detector with all analyzers."""
        self.http_analyzer = HTTPAnalyzer()
        self.dns_analyzer = DNSAnalyzer()
        self.ftp_analyzer = FTPAnalyzer()
        self.ssh_analyzer = SSHAnalyzer()

        self.protocol_stats = {
            'http': 0,
            'dns': 0,
            'ftp': 0,
            'ssh': 0,
            'other': 0,
        }

    def analyze_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Detect protocol and analyze packet.

        Args:
            packet: Scapy packet to analyze

        Returns:
            Dictionary with protocol analysis results
        """
        result = None

        # Try HTTP analyzer
        http_result = self.http_analyzer.analyze_packet(packet)
        if http_result:
            self.protocol_stats['http'] += 1
            result = {'protocol': 'HTTP', 'data': http_result}

        # Try DNS analyzer
        dns_result = self.dns_analyzer.analyze_packet(packet)
        if dns_result:
            self.protocol_stats['dns'] += 1
            result = {'protocol': 'DNS', 'data': dns_result}

        # Try FTP analyzer
        ftp_result = self.ftp_analyzer.analyze_packet(packet)
        if ftp_result:
            self.protocol_stats['ftp'] += 1
            result = {'protocol': 'FTP', 'data': ftp_result}

        # Try SSH analyzer
        ssh_result = self.ssh_analyzer.analyze_packet(packet)
        if ssh_result:
            self.protocol_stats['ssh'] += 1
            result = {'protocol': 'SSH', 'data': ssh_result}

        if not result:
            self.protocol_stats['other'] += 1

        return result

    def get_protocol_statistics(self) -> Dict[str, int]:
        """Get protocol distribution statistics."""
        return self.protocol_stats.copy()

    def get_http_analyzer(self) -> HTTPAnalyzer:
        """Get HTTP analyzer instance."""
        return self.http_analyzer

    def get_dns_analyzer(self) -> DNSAnalyzer:
        """Get DNS analyzer instance."""
        return self.dns_analyzer

    def get_ftp_analyzer(self) -> FTPAnalyzer:
        """Get FTP analyzer instance."""
        return self.ftp_analyzer

    def get_ssh_analyzer(self) -> SSHAnalyzer:
        """Get SSH analyzer instance."""
        return self.ssh_analyzer

"""
SSH protocol analyzer.
"""

from scapy.all import Packet, TCP, Raw, IP
from typing import Dict, Any, Optional, List
import re


class SSHAnalyzer:
    """
    Analyzes SSH traffic for version detection and potential attacks.
    """

    def __init__(self):
        """Initialize SSH analyzer."""
        self.connections = []
        self.version_info = []
        self.brute_force_attempts = {}

    def analyze_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Analyze packet for SSH traffic.

        Args:
            packet: Scapy packet to analyze

        Returns:
            Dictionary with SSH information or None
        """
        if not packet.haslayer(TCP) or not packet.haslayer(Raw):
            return None

        tcp_layer = packet[TCP]

        # SSH uses port 22
        if tcp_layer.dport != 22 and tcp_layer.sport != 22:
            return None

        raw_layer = packet[Raw]
        try:
            payload = raw_layer.load.decode('utf-8', errors='ignore')
        except:
            return None

        ssh_info = {
            'src_ip': packet[IP].src if packet.haslayer(IP) else None,
            'dst_ip': packet[IP].dst if packet.haslayer(IP) else None,
            'src_port': tcp_layer.sport,
            'dst_port': tcp_layer.dport,
        }

        # Check for SSH version exchange
        if payload.startswith('SSH-'):
            version_info = self._parse_ssh_version(payload)
            if version_info:
                ssh_info.update(version_info)
                ssh_info['type'] = 'version_exchange'
                self.version_info.append(ssh_info)

                # Track connection
                self._track_connection(ssh_info)

                return ssh_info

        return None

    def _parse_ssh_version(self, payload: str) -> Optional[Dict[str, Any]]:
        """Parse SSH version string."""
        # SSH version format: SSH-protoversion-softwareversion comments
        match = re.match(r'SSH-(\S+)-(\S+)\s*(.*)', payload.strip())
        if match:
            return {
                'protocol_version': match.group(1),
                'software_version': match.group(2),
                'comments': match.group(3).strip(),
                'full_version': payload.strip(),
            }
        return None

    def _track_connection(self, ssh_info: Dict[str, Any]) -> None:
        """Track SSH connections and detect brute force attempts."""
        src_ip = ssh_info.get('src_ip')
        dst_ip = ssh_info.get('dst_ip')

        connection_key = f"{src_ip}:{dst_ip}"

        if connection_key not in self.brute_force_attempts:
            self.brute_force_attempts[connection_key] = {
                'count': 0,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'first_seen': None,
                'last_seen': None,
            }

        self.brute_force_attempts[connection_key]['count'] += 1

        self.connections.append(ssh_info)

    def get_potential_brute_force(self, threshold: int = 10) -> List[Dict[str, Any]]:
        """
        Detect potential SSH brute force attempts.

        Args:
            threshold: Number of connections to consider suspicious

        Returns:
            List of potential brute force attempts
        """
        suspects = []

        for key, info in self.brute_force_attempts.items():
            if info['count'] >= threshold:
                suspects.append(info)

        return suspects

    def get_ssh_versions(self) -> List[Dict[str, Any]]:
        """Get SSH version information."""
        return self.version_info

    def get_statistics(self) -> Dict[str, Any]:
        """Get SSH traffic statistics."""
        protocol_versions = {}
        software_versions = {}

        for version in self.version_info:
            proto = version.get('protocol_version', 'UNKNOWN')
            software = version.get('software_version', 'UNKNOWN')

            protocol_versions[proto] = protocol_versions.get(proto, 0) + 1
            software_versions[software] = software_versions.get(software, 0) + 1

        return {
            'total_connections': len(self.connections),
            'unique_versions': len(self.version_info),
            'protocol_version_distribution': protocol_versions,
            'software_version_distribution': software_versions,
            'potential_brute_force': len(self.get_potential_brute_force()),
        }

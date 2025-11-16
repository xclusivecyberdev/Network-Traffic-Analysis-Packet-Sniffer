"""
Data exfiltration detection module.
"""

from scapy.all import Packet, IP, TCP, UDP, DNS
from typing import Dict, Any, List, Optional
from collections import defaultdict
import time


class ExfiltrationDetector:
    """
    Detects potential data exfiltration attempts.
    """

    def __init__(self, data_threshold: int = 10485760,  # 10MB
                 connection_threshold: int = 50):
        """
        Initialize exfiltration detector.

        Args:
            data_threshold: Threshold for suspicious data transfer (bytes)
            connection_threshold: Threshold for number of connections
        """
        self.data_threshold = data_threshold
        self.connection_threshold = connection_threshold

        self.data_transfers = defaultdict(lambda: {
            'bytes_sent': 0,
            'bytes_received': 0,
            'packets': 0,
            'first_seen': 0,
            'last_seen': 0,
            'ports': set(),
        })

        self.dns_tunneling_suspects = []
        self.large_transfers = []
        self.unusual_protocols = []
        self.alerts = []

    def analyze_packet(self, packet: Packet) -> List[Dict[str, Any]]:
        """
        Analyze packet for data exfiltration patterns.

        Args:
            packet: Scapy packet to analyze

        Returns:
            List of exfiltration alerts
        """
        alerts = []

        if not packet.haslayer(IP):
            return alerts

        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        packet_size = len(packet)

        # Track data transfers
        transfer_key = f"{src_ip}->{dst_ip}"
        current_time = time.time()

        if self.data_transfers[transfer_key]['first_seen'] == 0:
            self.data_transfers[transfer_key]['first_seen'] = current_time

        self.data_transfers[transfer_key]['bytes_sent'] += packet_size
        self.data_transfers[transfer_key]['packets'] += 1
        self.data_transfers[transfer_key]['last_seen'] = current_time

        # Track ports
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            self.data_transfers[transfer_key]['ports'].add(tcp_layer.dport)

            # Check for large data transfers
            large_transfer = self._detect_large_transfer(src_ip, dst_ip, transfer_key)
            if large_transfer:
                alerts.append(large_transfer)

            # Check for data exfiltration via unusual ports
            unusual_port = self._check_unusual_port_transfer(
                src_ip, dst_ip, tcp_layer.dport, packet_size
            )
            if unusual_port:
                alerts.append(unusual_port)

        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            self.data_transfers[transfer_key]['ports'].add(udp_layer.dport)

        # Check for DNS tunneling
        if packet.haslayer(DNS):
            dns_tunneling = self._detect_dns_tunneling(packet[DNS], src_ip, dst_ip)
            if dns_tunneling:
                alerts.append(dns_tunneling)

        # Check for beaconing behavior
        beaconing = self._detect_beaconing(src_ip, dst_ip)
        if beaconing:
            alerts.append(beaconing)

        # Store alerts
        for alert in alerts:
            alert['timestamp'] = time.time()
            self.alerts.append(alert)

        return alerts

    def _detect_large_transfer(self, src_ip: str, dst_ip: str,
                               transfer_key: str) -> Optional[Dict[str, Any]]:
        """Detect suspiciously large data transfers."""
        transfer_data = self.data_transfers[transfer_key]

        if transfer_data['bytes_sent'] > self.data_threshold:
            duration = transfer_data['last_seen'] - transfer_data['first_seen']
            transfer_rate = transfer_data['bytes_sent'] / duration if duration > 0 else 0

            alert = {
                'type': 'large_data_transfer',
                'severity': 'high',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'bytes_transferred': transfer_data['bytes_sent'],
                'packets': transfer_data['packets'],
                'duration': duration,
                'transfer_rate': transfer_rate,
                'ports_used': list(transfer_data['ports']),
                'description': f'Large data transfer detected: {src_ip} -> {dst_ip} ({transfer_data["bytes_sent"] / 1024 / 1024:.2f} MB)',
            }

            if alert not in self.large_transfers:
                self.large_transfers.append(alert)

            return alert

        return None

    def _check_unusual_port_transfer(self, src_ip: str, dst_ip: str,
                                    dst_port: int, packet_size: int) -> Optional[Dict[str, Any]]:
        """Check for data exfiltration via unusual ports."""
        # Common ports that shouldn't have large data transfers
        unusual_ports = [53, 67, 68, 123, 161, 162]  # DNS, DHCP, NTP, SNMP

        if dst_port in unusual_ports and packet_size > 1024:
            return {
                'type': 'unusual_port_transfer',
                'severity': 'medium',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'port': dst_port,
                'packet_size': packet_size,
                'description': f'Unusual data transfer on port {dst_port} from {src_ip} to {dst_ip}',
            }

        return None

    def _detect_dns_tunneling(self, dns_layer: DNS, src_ip: str,
                             dst_ip: str) -> Optional[Dict[str, Any]]:
        """Detect potential DNS tunneling."""
        if not dns_layer.qd:
            return None

        query = dns_layer.qd
        qname = query.qname.decode() if isinstance(query.qname, bytes) else str(query.qname)

        # Check for suspiciously long subdomain (common in DNS tunneling)
        parts = qname.split('.')
        for part in parts:
            if len(part) > 40:
                alert = {
                    'type': 'dns_tunneling',
                    'severity': 'high',
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'query': qname,
                    'subdomain_length': len(part),
                    'description': f'Potential DNS tunneling detected: long subdomain in query from {src_ip}',
                }

                if alert not in self.dns_tunneling_suspects:
                    self.dns_tunneling_suspects.append(alert)

                return alert

        return None

    def _detect_beaconing(self, src_ip: str, dst_ip: str) -> Optional[Dict[str, Any]]:
        """Detect beaconing behavior (regular C2 communication)."""
        transfer_key = f"{src_ip}->{dst_ip}"
        transfer_data = self.data_transfers[transfer_key]

        # Simple beaconing detection: many small packets over time
        if transfer_data['packets'] > 100:
            duration = transfer_data['last_seen'] - transfer_data['first_seen']
            if duration > 60:  # At least 1 minute
                avg_interval = duration / transfer_data['packets']

                # Regular intervals might indicate beaconing
                if 1 < avg_interval < 60:  # Between 1 and 60 seconds
                    return {
                        'type': 'beaconing',
                        'severity': 'high',
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'packet_count': transfer_data['packets'],
                        'duration': duration,
                        'average_interval': avg_interval,
                        'description': f'Potential beaconing behavior detected: {src_ip} -> {dst_ip} (avg interval: {avg_interval:.2f}s)',
                    }

        return None

    def get_high_volume_transfers(self, min_bytes: int = 1048576) -> List[Dict[str, Any]]:
        """
        Get high-volume data transfers.

        Args:
            min_bytes: Minimum bytes threshold (default: 1MB)

        Returns:
            List of high-volume transfers
        """
        high_volume = []

        for transfer_key, data in self.data_transfers.items():
            if data['bytes_sent'] >= min_bytes:
                src_ip, dst_ip = transfer_key.split('->')
                high_volume.append({
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'bytes_sent': data['bytes_sent'],
                    'packets': data['packets'],
                    'duration': data['last_seen'] - data['first_seen'],
                    'ports': list(data['ports']),
                })

        return sorted(high_volume, key=lambda x: x['bytes_sent'], reverse=True)

    def get_dns_tunneling_suspects(self) -> List[Dict[str, Any]]:
        """Get potential DNS tunneling attempts."""
        return self.dns_tunneling_suspects

    def get_alerts(self, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Get all exfiltration alerts.

        Args:
            severity: Filter by severity level

        Returns:
            List of alerts
        """
        if severity:
            return [alert for alert in self.alerts if alert.get('severity') == severity]
        return self.alerts

    def get_summary(self) -> Dict[str, Any]:
        """Get exfiltration detection summary."""
        severity_counts = defaultdict(int)
        type_counts = defaultdict(int)

        for alert in self.alerts:
            severity_counts[alert.get('severity', 'unknown')] += 1
            type_counts[alert.get('type', 'unknown')] += 1

        return {
            'total_alerts': len(self.alerts),
            'by_severity': dict(severity_counts),
            'by_type': dict(type_counts),
            'large_transfers': len(self.large_transfers),
            'dns_tunneling_suspects': len(self.dns_tunneling_suspects),
            'total_connections_tracked': len(self.data_transfers),
        }

    def reset(self) -> None:
        """Reset all tracking data."""
        self.data_transfers.clear()
        self.dns_tunneling_suspects.clear()
        self.large_transfers.clear()
        self.unusual_protocols.clear()
        self.alerts.clear()

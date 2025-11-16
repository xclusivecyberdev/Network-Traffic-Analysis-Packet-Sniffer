"""
Anomaly and suspicious pattern detection.
"""

from scapy.all import Packet, IP, TCP, UDP, ICMP
from typing import Dict, Any, List, Set
from collections import defaultdict
import time


class AnomalyDetector:
    """
    Detects anomalies and suspicious patterns in network traffic.
    """

    def __init__(self):
        """Initialize anomaly detector."""
        self.alerts = []

        # Port scanning detection
        self.port_scan_tracking = defaultdict(lambda: {
            'ports': set(),
            'first_seen': 0,
            'last_seen': 0,
        })

        # SYN flood detection
        self.syn_tracking = defaultdict(int)

        # ICMP flood detection
        self.icmp_tracking = defaultdict(lambda: {
            'count': 0,
            'first_seen': 0,
        })

        # Connection tracking
        self.connection_tracking = defaultdict(lambda: {
            'count': 0,
            'first_seen': 0,
        })

        # Unusual port activity
        self.suspicious_ports = set([
            1337, 31337, 12345, 54321,  # Common backdoor ports
            6667, 6668, 6669,  # IRC
            1234, 3127, 3128, 8123,  # Proxy ports
        ])

    def analyze_packet(self, packet: Packet) -> List[Dict[str, Any]]:
        """
        Analyze packet for suspicious patterns.

        Args:
            packet: Scapy packet to analyze

        Returns:
            List of detected anomalies
        """
        anomalies = []

        if not packet.haslayer(IP):
            return anomalies

        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

        # Check for port scanning
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]

            # SYN scan detection
            if tcp_layer.flags == 'S':
                port_scan = self._detect_port_scan(src_ip, dst_ip, tcp_layer.dport)
                if port_scan:
                    anomalies.append(port_scan)

                # SYN flood detection
                syn_flood = self._detect_syn_flood(dst_ip)
                if syn_flood:
                    anomalies.append(syn_flood)

            # Suspicious port usage
            suspicious_port = self._check_suspicious_port(
                src_ip, dst_ip, tcp_layer.sport, tcp_layer.dport
            )
            if suspicious_port:
                anomalies.append(suspicious_port)

        # ICMP flood detection
        if packet.haslayer(ICMP):
            icmp_flood = self._detect_icmp_flood(src_ip, dst_ip)
            if icmp_flood:
                anomalies.append(icmp_flood)

        # Unusual connection patterns
        connection_anomaly = self._detect_connection_anomaly(src_ip, dst_ip)
        if connection_anomaly:
            anomalies.append(connection_anomaly)

        # Fragmented packet anomaly
        if ip_layer.flags == 'MF' or ip_layer.frag > 0:
            fragmentation = self._check_fragmentation(src_ip, dst_ip, ip_layer)
            if fragmentation:
                anomalies.append(fragmentation)

        # Store all anomalies
        for anomaly in anomalies:
            self.alerts.append({
                **anomaly,
                'timestamp': time.time(),
            })

        return anomalies

    def _detect_port_scan(self, src_ip: str, dst_ip: str, dst_port: int) -> Optional[Dict[str, Any]]:
        """Detect port scanning activity."""
        scan_key = f"{src_ip}->{dst_ip}"
        current_time = time.time()

        if scan_key not in self.port_scan_tracking:
            self.port_scan_tracking[scan_key]['first_seen'] = current_time

        self.port_scan_tracking[scan_key]['ports'].add(dst_port)
        self.port_scan_tracking[scan_key]['last_seen'] = current_time

        # Check if scanning multiple ports in short time
        scan_data = self.port_scan_tracking[scan_key]
        time_window = scan_data['last_seen'] - scan_data['first_seen']

        if len(scan_data['ports']) > 20 and time_window < 60:
            return {
                'type': 'port_scan',
                'severity': 'high',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'ports_scanned': len(scan_data['ports']),
                'time_window': time_window,
                'description': f'Possible port scan detected: {src_ip} scanned {len(scan_data["ports"])} ports on {dst_ip}',
            }

        return None

    def _detect_syn_flood(self, dst_ip: str) -> Optional[Dict[str, Any]]:
        """Detect SYN flood attack."""
        self.syn_tracking[dst_ip] += 1

        # Check rate (simple threshold)
        if self.syn_tracking[dst_ip] > 100:
            return {
                'type': 'syn_flood',
                'severity': 'critical',
                'dst_ip': dst_ip,
                'syn_count': self.syn_tracking[dst_ip],
                'description': f'Possible SYN flood attack against {dst_ip}',
            }

        return None

    def _detect_icmp_flood(self, src_ip: str, dst_ip: str) -> Optional[Dict[str, Any]]:
        """Detect ICMP flood."""
        flood_key = f"{src_ip}->{dst_ip}"
        current_time = time.time()

        if flood_key not in self.icmp_tracking or \
           current_time - self.icmp_tracking[flood_key]['first_seen'] > 10:
            self.icmp_tracking[flood_key] = {
                'count': 0,
                'first_seen': current_time,
            }

        self.icmp_tracking[flood_key]['count'] += 1

        # Check for excessive ICMP packets
        if self.icmp_tracking[flood_key]['count'] > 50:
            return {
                'type': 'icmp_flood',
                'severity': 'high',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'packet_count': self.icmp_tracking[flood_key]['count'],
                'description': f'Possible ICMP flood from {src_ip} to {dst_ip}',
            }

        return None

    def _check_suspicious_port(self, src_ip: str, dst_ip: str,
                               src_port: int, dst_port: int) -> Optional[Dict[str, Any]]:
        """Check for suspicious port usage."""
        if dst_port in self.suspicious_ports or src_port in self.suspicious_ports:
            return {
                'type': 'suspicious_port',
                'severity': 'medium',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'suspicious_port': dst_port if dst_port in self.suspicious_ports else src_port,
                'description': f'Suspicious port usage detected: {src_ip}:{src_port} -> {dst_ip}:{dst_port}',
            }

        return None

    def _detect_connection_anomaly(self, src_ip: str, dst_ip: str) -> Optional[Dict[str, Any]]:
        """Detect unusual connection patterns."""
        conn_key = f"{src_ip}->{dst_ip}"
        current_time = time.time()

        if conn_key not in self.connection_tracking:
            self.connection_tracking[conn_key]['first_seen'] = current_time

        self.connection_tracking[conn_key]['count'] += 1

        # Check for excessive connections
        if self.connection_tracking[conn_key]['count'] > 200:
            return {
                'type': 'connection_anomaly',
                'severity': 'medium',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'connection_count': self.connection_tracking[conn_key]['count'],
                'description': f'Unusual connection pattern: {src_ip} has made {self.connection_tracking[conn_key]["count"]} connections to {dst_ip}',
            }

        return None

    def _check_fragmentation(self, src_ip: str, dst_ip: str, ip_layer: IP) -> Optional[Dict[str, Any]]:
        """Check for suspicious IP fragmentation."""
        # Fragmentation can be used in attacks
        if ip_layer.frag > 100:  # Unusual fragment offset
            return {
                'type': 'suspicious_fragmentation',
                'severity': 'medium',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'fragment_offset': ip_layer.frag,
                'flags': str(ip_layer.flags),
                'description': f'Suspicious IP fragmentation detected from {src_ip}',
            }

        return None

    def get_alerts(self, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Get all alerts, optionally filtered by severity.

        Args:
            severity: Filter by severity level (critical, high, medium, low)

        Returns:
            List of alerts
        """
        if severity:
            return [alert for alert in self.alerts if alert.get('severity') == severity]
        return self.alerts

    def get_alert_summary(self) -> Dict[str, Any]:
        """Get summary of alerts."""
        severity_counts = defaultdict(int)
        type_counts = defaultdict(int)

        for alert in self.alerts:
            severity_counts[alert.get('severity', 'unknown')] += 1
            type_counts[alert.get('type', 'unknown')] += 1

        return {
            'total_alerts': len(self.alerts),
            'by_severity': dict(severity_counts),
            'by_type': dict(type_counts),
            'critical_count': severity_counts.get('critical', 0),
            'high_count': severity_counts.get('high', 0),
            'medium_count': severity_counts.get('medium', 0),
        }

    def reset(self) -> None:
        """Reset all tracking data."""
        self.alerts.clear()
        self.port_scan_tracking.clear()
        self.syn_tracking.clear()
        self.icmp_tracking.clear()
        self.connection_tracking.clear()

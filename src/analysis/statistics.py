"""
Traffic statistics collection and analysis.
"""

from scapy.all import Packet, IP, IPv6, TCP, UDP, ICMP
from typing import Dict, Any, List
from collections import defaultdict
from datetime import datetime
import time


class TrafficStatistics:
    """
    Collects and analyzes network traffic statistics.
    """

    def __init__(self):
        """Initialize statistics collector."""
        self.total_packets = 0
        self.total_bytes = 0
        self.start_time = time.time()

        # Protocol statistics
        self.protocol_counts = defaultdict(int)
        self.protocol_bytes = defaultdict(int)

        # IP statistics
        self.src_ips = defaultdict(int)
        self.dst_ips = defaultdict(int)
        self.ip_pairs = defaultdict(int)

        # Port statistics
        self.src_ports = defaultdict(int)
        self.dst_ports = defaultdict(int)
        self.port_pairs = defaultdict(int)

        # Size statistics
        self.packet_sizes = []
        self.min_packet_size = float('inf')
        self.max_packet_size = 0

        # Timing statistics
        self.packet_times = []
        self.last_packet_time = None

        # Top talkers
        self.conversation_bytes = defaultdict(int)

    def process_packet(self, packet: Packet) -> None:
        """
        Process packet and update statistics.

        Args:
            packet: Scapy packet to analyze
        """
        self.total_packets += 1
        packet_size = len(packet)
        self.total_bytes += packet_size

        # Update size statistics
        self.packet_sizes.append(packet_size)
        self.min_packet_size = min(self.min_packet_size, packet_size)
        self.max_packet_size = max(self.max_packet_size, packet_size)

        # Update timing
        current_time = time.time()
        self.packet_times.append(current_time)
        self.last_packet_time = current_time

        # Protocol statistics
        protocol = self._get_protocol(packet)
        self.protocol_counts[protocol] += 1
        self.protocol_bytes[protocol] += packet_size

        # IP statistics
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            self.src_ips[ip_layer.src] += 1
            self.dst_ips[ip_layer.dst] += 1

            # Track conversations
            ip_pair = tuple(sorted([ip_layer.src, ip_layer.dst]))
            self.ip_pairs[ip_pair] += 1
            self.conversation_bytes[ip_pair] += packet_size

        elif packet.haslayer(IPv6):
            ipv6_layer = packet[IPv6]
            self.src_ips[ipv6_layer.src] += 1
            self.dst_ips[ipv6_layer.dst] += 1

            ip_pair = tuple(sorted([ipv6_layer.src, ipv6_layer.dst]))
            self.ip_pairs[ip_pair] += 1
            self.conversation_bytes[ip_pair] += packet_size

        # Port statistics
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            self.src_ports[tcp_layer.sport] += 1
            self.dst_ports[tcp_layer.dport] += 1

            port_pair = tuple(sorted([tcp_layer.sport, tcp_layer.dport]))
            self.port_pairs[port_pair] += 1

        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            self.src_ports[udp_layer.sport] += 1
            self.dst_ports[udp_layer.dport] += 1

            port_pair = tuple(sorted([udp_layer.sport, udp_layer.dport]))
            self.port_pairs[port_pair] += 1

    @staticmethod
    def _get_protocol(packet: Packet) -> str:
        """Determine packet protocol."""
        if packet.haslayer(TCP):
            return 'TCP'
        elif packet.haslayer(UDP):
            return 'UDP'
        elif packet.haslayer(ICMP):
            return 'ICMP'
        elif packet.haslayer(IPv6):
            return 'IPv6'
        elif packet.haslayer('ARP'):
            return 'ARP'
        else:
            return 'Other'

    def get_summary(self) -> Dict[str, Any]:
        """Get comprehensive statistics summary."""
        duration = time.time() - self.start_time

        summary = {
            'total_packets': self.total_packets,
            'total_bytes': self.total_bytes,
            'duration_seconds': duration,
            'packets_per_second': self.total_packets / duration if duration > 0 else 0,
            'bytes_per_second': self.total_bytes / duration if duration > 0 else 0,
            'average_packet_size': sum(self.packet_sizes) / len(self.packet_sizes) if self.packet_sizes else 0,
            'min_packet_size': self.min_packet_size if self.min_packet_size != float('inf') else 0,
            'max_packet_size': self.max_packet_size,
            'unique_src_ips': len(self.src_ips),
            'unique_dst_ips': len(self.dst_ips),
            'unique_conversations': len(self.ip_pairs),
            'protocol_distribution': dict(self.protocol_counts),
            'protocol_bytes': dict(self.protocol_bytes),
        }

        return summary

    def get_top_talkers(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get top talkers by bytes transferred.

        Args:
            limit: Number of top talkers to return

        Returns:
            List of top talking IP pairs
        """
        sorted_conversations = sorted(
            self.conversation_bytes.items(),
            key=lambda x: x[1],
            reverse=True
        )[:limit]

        return [
            {
                'ip_pair': ip_pair,
                'bytes': bytes_count,
                'packets': self.ip_pairs[ip_pair],
            }
            for ip_pair, bytes_count in sorted_conversations
        ]

    def get_top_ports(self, limit: int = 10) -> Dict[str, List[tuple]]:
        """
        Get most active ports.

        Args:
            limit: Number of top ports to return

        Returns:
            Dictionary with source and destination port statistics
        """
        return {
            'source_ports': sorted(
                self.src_ports.items(),
                key=lambda x: x[1],
                reverse=True
            )[:limit],
            'destination_ports': sorted(
                self.dst_ports.items(),
                key=lambda x: x[1],
                reverse=True
            )[:limit],
        }

    def get_top_ips(self, limit: int = 10) -> Dict[str, List[tuple]]:
        """
        Get most active IP addresses.

        Args:
            limit: Number of top IPs to return

        Returns:
            Dictionary with source and destination IP statistics
        """
        return {
            'source_ips': sorted(
                self.src_ips.items(),
                key=lambda x: x[1],
                reverse=True
            )[:limit],
            'destination_ips': sorted(
                self.dst_ips.items(),
                key=lambda x: x[1],
                reverse=True
            )[:limit],
        }

    def get_bandwidth_over_time(self, interval: int = 1) -> List[Dict[str, Any]]:
        """
        Calculate bandwidth usage over time intervals.

        Args:
            interval: Time interval in seconds

        Returns:
            List of bandwidth measurements
        """
        if not self.packet_times or len(self.packet_times) != len(self.packet_sizes):
            return []

        bandwidth_data = []
        start_time = self.packet_times[0]
        current_interval_start = start_time
        current_bytes = 0
        current_packets = 0

        for packet_time, packet_size in zip(self.packet_times, self.packet_sizes):
            if packet_time - current_interval_start >= interval:
                bandwidth_data.append({
                    'timestamp': current_interval_start,
                    'bytes': current_bytes,
                    'packets': current_packets,
                    'bytes_per_second': current_bytes / interval,
                    'packets_per_second': current_packets / interval,
                })
                current_interval_start += interval
                current_bytes = 0
                current_packets = 0

            current_bytes += packet_size
            current_packets += 1

        # Add final interval
        if current_packets > 0:
            bandwidth_data.append({
                'timestamp': current_interval_start,
                'bytes': current_bytes,
                'packets': current_packets,
                'bytes_per_second': current_bytes / interval,
                'packets_per_second': current_packets / interval,
            })

        return bandwidth_data

    def reset(self) -> None:
        """Reset all statistics."""
        self.__init__()

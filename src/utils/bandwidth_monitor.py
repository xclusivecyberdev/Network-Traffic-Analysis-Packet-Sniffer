"""
Bandwidth monitoring and rate calculation.
"""

from typing import Dict, Any, List
from collections import deque
import time


class BandwidthMonitor:
    """
    Monitors bandwidth usage in real-time.
    """

    def __init__(self, window_size: int = 60):
        """
        Initialize bandwidth monitor.

        Args:
            window_size: Time window in seconds for rate calculation
        """
        self.window_size = window_size
        self.packet_history = deque(maxlen=10000)
        self.byte_history = deque(maxlen=10000)

        # Per-IP tracking
        self.ip_stats = {}

        # Interface statistics
        self.total_bytes = 0
        self.total_packets = 0
        self.start_time = time.time()

    def add_packet(self, packet_size: int, src_ip: str = None,
                   dst_ip: str = None, timestamp: float = None) -> None:
        """
        Record a packet for bandwidth monitoring.

        Args:
            packet_size: Size of packet in bytes
            src_ip: Source IP address
            dst_ip: Destination IP address
            timestamp: Packet timestamp (default: current time)
        """
        if timestamp is None:
            timestamp = time.time()

        self.packet_history.append((timestamp, packet_size))
        self.byte_history.append((timestamp, packet_size))
        self.total_bytes += packet_size
        self.total_packets += 1

        # Track per-IP statistics
        if src_ip:
            if src_ip not in self.ip_stats:
                self.ip_stats[src_ip] = {
                    'sent_bytes': 0,
                    'sent_packets': 0,
                    'received_bytes': 0,
                    'received_packets': 0,
                }
            self.ip_stats[src_ip]['sent_bytes'] += packet_size
            self.ip_stats[src_ip]['sent_packets'] += 1

        if dst_ip:
            if dst_ip not in self.ip_stats:
                self.ip_stats[dst_ip] = {
                    'sent_bytes': 0,
                    'sent_packets': 0,
                    'received_bytes': 0,
                    'received_packets': 0,
                }
            self.ip_stats[dst_ip]['received_bytes'] += packet_size
            self.ip_stats[dst_ip]['received_packets'] += 1

    def get_current_rate(self) -> Dict[str, float]:
        """
        Get current bandwidth rate.

        Returns:
            Dictionary with bytes_per_second and packets_per_second
        """
        current_time = time.time()
        cutoff_time = current_time - self.window_size

        # Count packets and bytes in window
        recent_bytes = sum(
            size for timestamp, size in self.byte_history
            if timestamp >= cutoff_time
        )

        recent_packets = sum(
            1 for timestamp, _ in self.packet_history
            if timestamp >= cutoff_time
        )

        # Calculate actual time span
        if self.packet_history:
            oldest_timestamp = min(
                timestamp for timestamp, _ in self.packet_history
                if timestamp >= cutoff_time
            ) if any(timestamp >= cutoff_time for timestamp, _ in self.packet_history) else current_time

            time_span = current_time - oldest_timestamp
            time_span = max(time_span, 1)  # Avoid division by zero
        else:
            time_span = 1

        return {
            'bytes_per_second': recent_bytes / time_span,
            'packets_per_second': recent_packets / time_span,
            'bits_per_second': (recent_bytes * 8) / time_span,
            'megabits_per_second': (recent_bytes * 8) / time_span / 1_000_000,
        }

    def get_average_rate(self) -> Dict[str, float]:
        """
        Get average bandwidth rate since monitoring started.

        Returns:
            Dictionary with average rates
        """
        duration = time.time() - self.start_time
        if duration == 0:
            duration = 1

        return {
            'bytes_per_second': self.total_bytes / duration,
            'packets_per_second': self.total_packets / duration,
            'bits_per_second': (self.total_bytes * 8) / duration,
            'megabits_per_second': (self.total_bytes * 8) / duration / 1_000_000,
        }

    def get_ip_statistics(self, ip: str) -> Dict[str, Any]:
        """
        Get bandwidth statistics for specific IP.

        Args:
            ip: IP address

        Returns:
            Dictionary with IP statistics
        """
        if ip not in self.ip_stats:
            return {
                'sent_bytes': 0,
                'sent_packets': 0,
                'received_bytes': 0,
                'received_packets': 0,
                'total_bytes': 0,
                'total_packets': 0,
            }

        stats = self.ip_stats[ip].copy()
        stats['total_bytes'] = stats['sent_bytes'] + stats['received_bytes']
        stats['total_packets'] = stats['sent_packets'] + stats['received_packets']

        return stats

    def get_top_bandwidth_users(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get top bandwidth users.

        Args:
            limit: Number of top users to return

        Returns:
            List of top bandwidth users
        """
        ip_usage = []

        for ip, stats in self.ip_stats.items():
            total_bytes = stats['sent_bytes'] + stats['received_bytes']
            ip_usage.append({
                'ip': ip,
                'total_bytes': total_bytes,
                'sent_bytes': stats['sent_bytes'],
                'received_bytes': stats['received_bytes'],
                'total_packets': stats['sent_packets'] + stats['received_packets'],
            })

        return sorted(ip_usage, key=lambda x: x['total_bytes'], reverse=True)[:limit]

    def get_summary(self) -> Dict[str, Any]:
        """Get comprehensive bandwidth summary."""
        duration = time.time() - self.start_time
        current_rate = self.get_current_rate()
        average_rate = self.get_average_rate()

        return {
            'total_bytes': self.total_bytes,
            'total_packets': self.total_packets,
            'duration_seconds': duration,
            'current_rate': current_rate,
            'average_rate': average_rate,
            'tracked_ips': len(self.ip_stats),
            'total_megabytes': self.total_bytes / 1024 / 1024,
        }

    def reset(self) -> None:
        """Reset all bandwidth statistics."""
        self.packet_history.clear()
        self.byte_history.clear()
        self.ip_stats.clear()
        self.total_bytes = 0
        self.total_packets = 0
        self.start_time = time.time()

"""
Network flow analysis and tracking.
"""

from scapy.all import Packet, IP, IPv6, TCP, UDP
from typing import Dict, Any, Optional, List, Tuple
from collections import defaultdict
import time


class Flow:
    """Represents a network flow."""

    def __init__(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str):
        """Initialize flow."""
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol

        self.packets = 0
        self.bytes = 0
        self.start_time = time.time()
        self.last_seen = self.start_time
        self.duration = 0

        self.forward_packets = 0
        self.forward_bytes = 0
        self.backward_packets = 0
        self.backward_bytes = 0

    def add_packet(self, packet: Packet, direction: str = 'forward') -> None:
        """Add packet to flow."""
        self.packets += 1
        packet_size = len(packet)
        self.bytes += packet_size
        self.last_seen = time.time()
        self.duration = self.last_seen - self.start_time

        if direction == 'forward':
            self.forward_packets += 1
            self.forward_bytes += packet_size
        else:
            self.backward_packets += 1
            self.backward_bytes += packet_size

    def to_dict(self) -> Dict[str, Any]:
        """Convert flow to dictionary."""
        return {
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'packets': self.packets,
            'bytes': self.bytes,
            'duration': self.duration,
            'start_time': self.start_time,
            'last_seen': self.last_seen,
            'forward_packets': self.forward_packets,
            'forward_bytes': self.forward_bytes,
            'backward_packets': self.backward_packets,
            'backward_bytes': self.backward_bytes,
            'packets_per_second': self.packets / self.duration if self.duration > 0 else 0,
            'bytes_per_second': self.bytes / self.duration if self.duration > 0 else 0,
        }


class FlowAnalyzer:
    """
    Analyzes network flows and tracks connections.
    """

    def __init__(self, timeout: int = 300):
        """
        Initialize flow analyzer.

        Args:
            timeout: Flow timeout in seconds
        """
        self.timeout = timeout
        self.flows: Dict[str, Flow] = {}
        self.completed_flows: List[Flow] = []

    def process_packet(self, packet: Packet) -> Optional[Flow]:
        """
        Process packet and update flows.

        Args:
            packet: Scapy packet to process

        Returns:
            Flow object or None
        """
        flow_key, direction = self._get_flow_key(packet)
        if not flow_key:
            return None

        # Check if flow exists
        if flow_key not in self.flows:
            # Create new flow
            flow = self._create_flow(packet)
            if flow:
                self.flows[flow_key] = flow
        else:
            flow = self.flows[flow_key]

        # Add packet to flow
        if flow:
            flow.add_packet(packet, direction)

        # Clean up timed-out flows
        self._cleanup_flows()

        return flow

    def _get_flow_key(self, packet: Packet) -> Tuple[Optional[str], str]:
        """
        Generate bidirectional flow key.

        Returns:
            Tuple of (flow_key, direction)
        """
        if not (packet.haslayer(IP) or packet.haslayer(IPv6)):
            return None, ''

        # Extract IP addresses
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        else:
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst

        # Extract ports and protocol
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            protocol = 'TCP'
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            protocol = 'UDP'
        else:
            src_port = 0
            dst_port = 0
            protocol = 'OTHER'

        # Create bidirectional key
        forward_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}/{protocol}"
        backward_key = f"{dst_ip}:{dst_port}->{src_ip}:{src_port}/{protocol}"

        # Check which direction
        if forward_key in self.flows:
            return forward_key, 'forward'
        elif backward_key in self.flows:
            return backward_key, 'backward'
        else:
            # New flow - use forward key
            return forward_key, 'forward'

    def _create_flow(self, packet: Packet) -> Optional[Flow]:
        """Create new flow from packet."""
        if not (packet.haslayer(IP) or packet.haslayer(IPv6)):
            return None

        # Extract IP addresses
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        else:
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst

        # Extract ports and protocol
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            protocol = 'TCP'
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            protocol = 'UDP'
        else:
            src_port = 0
            dst_port = 0
            protocol = 'OTHER'

        return Flow(src_ip, dst_ip, src_port, dst_port, protocol)

    def _cleanup_flows(self) -> None:
        """Remove timed-out flows."""
        current_time = time.time()
        flows_to_remove = []

        for key, flow in self.flows.items():
            if current_time - flow.last_seen > self.timeout:
                flows_to_remove.append(key)
                self.completed_flows.append(flow)

        for key in flows_to_remove:
            del self.flows[key]

    def get_active_flows(self) -> List[Dict[str, Any]]:
        """Get all active flows."""
        return [flow.to_dict() for flow in self.flows.values()]

    def get_completed_flows(self) -> List[Dict[str, Any]]:
        """Get all completed flows."""
        return [flow.to_dict() for flow in self.completed_flows]

    def get_flow_statistics(self) -> Dict[str, Any]:
        """Get flow statistics."""
        all_flows = list(self.flows.values()) + self.completed_flows

        if not all_flows:
            return {
                'active_flows': 0,
                'completed_flows': 0,
                'total_flows': 0,
            }

        total_packets = sum(f.packets for f in all_flows)
        total_bytes = sum(f.bytes for f in all_flows)
        avg_duration = sum(f.duration for f in all_flows) / len(all_flows)

        return {
            'active_flows': len(self.flows),
            'completed_flows': len(self.completed_flows),
            'total_flows': len(all_flows),
            'total_packets': total_packets,
            'total_bytes': total_bytes,
            'average_flow_duration': avg_duration,
            'average_packets_per_flow': total_packets / len(all_flows),
            'average_bytes_per_flow': total_bytes / len(all_flows),
        }

    def get_long_lived_flows(self, min_duration: int = 60) -> List[Dict[str, Any]]:
        """
        Get long-lived flows.

        Args:
            min_duration: Minimum flow duration in seconds

        Returns:
            List of long-lived flows
        """
        long_flows = []

        for flow in list(self.flows.values()) + self.completed_flows:
            if flow.duration >= min_duration:
                long_flows.append(flow.to_dict())

        return sorted(long_flows, key=lambda x: x['duration'], reverse=True)

    def get_high_volume_flows(self, min_bytes: int = 1048576) -> List[Dict[str, Any]]:
        """
        Get high-volume flows.

        Args:
            min_bytes: Minimum bytes threshold (default: 1MB)

        Returns:
            List of high-volume flows
        """
        high_volume = []

        for flow in list(self.flows.values()) + self.completed_flows:
            if flow.bytes >= min_bytes:
                high_volume.append(flow.to_dict())

        return sorted(high_volume, key=lambda x: x['bytes'], reverse=True)

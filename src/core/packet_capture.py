"""
Packet capture module using Scapy.
"""

from scapy.all import (
    sniff, wrpcap, rdpcap, get_if_list, conf,
    Packet, PacketList
)
from scapy.error import Scapy_Exception
from typing import Callable, Optional, List, Dict, Any
import threading
import time
import os
from datetime import datetime
from collections import defaultdict


class PacketCapture:
    """
    Handles packet capture from network interfaces or PCAP files.
    """

    def __init__(self, interface: Optional[str] = None,
                 bpf_filter: Optional[str] = None,
                 promisc: bool = True):
        """
        Initialize packet capture.

        Args:
            interface: Network interface to capture from (None for all)
            bpf_filter: Berkeley Packet Filter string
            promisc: Enable promiscuous mode
        """
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.promisc = promisc
        self.packets: List[Packet] = []
        self.is_capturing = False
        self.capture_thread: Optional[threading.Thread] = None
        self.packet_callbacks: List[Callable] = []
        self.stats = {
            'total_packets': 0,
            'total_bytes': 0,
            'start_time': None,
            'end_time': None,
            'protocols': defaultdict(int),
        }

    @staticmethod
    def list_interfaces() -> List[str]:
        """
        Get list of available network interfaces.

        Returns:
            List of interface names
        """
        return get_if_list()

    def add_callback(self, callback: Callable[[Packet], None]) -> None:
        """
        Add callback function to be called for each captured packet.

        Args:
            callback: Function that takes a Packet as argument
        """
        self.packet_callbacks.append(callback)

    def _process_packet(self, packet: Packet) -> None:
        """Internal packet processing."""
        self.packets.append(packet)
        self.stats['total_packets'] += 1
        self.stats['total_bytes'] += len(packet)

        # Update protocol statistics
        if packet.haslayer('IP'):
            proto = packet['IP'].proto
            proto_name = self._get_protocol_name(proto)
            self.stats['protocols'][proto_name] += 1
        elif packet.haslayer('ARP'):
            self.stats['protocols']['ARP'] += 1
        elif packet.haslayer('IPv6'):
            self.stats['protocols']['IPv6'] += 1

        # Call registered callbacks
        for callback in self.packet_callbacks:
            try:
                callback(packet)
            except Exception as e:
                print(f"Error in packet callback: {e}")

    @staticmethod
    def _get_protocol_name(proto_num: int) -> str:
        """Convert protocol number to name."""
        protocols = {
            1: 'ICMP',
            6: 'TCP',
            17: 'UDP',
            41: 'IPv6',
            47: 'GRE',
            50: 'ESP',
            51: 'AH',
            89: 'OSPF',
        }
        return protocols.get(proto_num, f'Unknown({proto_num})')

    def start_capture(self, count: int = 0, timeout: Optional[int] = None,
                     store: bool = True) -> None:
        """
        Start capturing packets in a separate thread.

        Args:
            count: Number of packets to capture (0 for unlimited)
            timeout: Capture timeout in seconds
            store: Whether to store captured packets
        """
        if self.is_capturing:
            print("Capture already in progress")
            return

        self.is_capturing = True
        self.stats['start_time'] = datetime.now()

        def capture_worker():
            try:
                sniff(
                    iface=self.interface,
                    filter=self.bpf_filter,
                    prn=self._process_packet if store else None,
                    count=count,
                    timeout=timeout,
                    promisc=self.promisc,
                    store=store,
                    stop_filter=lambda _: not self.is_capturing
                )
            except Scapy_Exception as e:
                print(f"Capture error: {e}")
            finally:
                self.is_capturing = False
                self.stats['end_time'] = datetime.now()

        self.capture_thread = threading.Thread(target=capture_worker, daemon=True)
        self.capture_thread.start()

    def stop_capture(self) -> None:
        """Stop packet capture."""
        if not self.is_capturing:
            return

        self.is_capturing = False
        if self.capture_thread:
            self.capture_thread.join(timeout=5)
        self.stats['end_time'] = datetime.now()

    def capture_sync(self, count: int = 10, timeout: Optional[int] = None) -> PacketList:
        """
        Synchronous packet capture (blocking).

        Args:
            count: Number of packets to capture
            timeout: Capture timeout in seconds

        Returns:
            PacketList of captured packets
        """
        self.stats['start_time'] = datetime.now()

        try:
            packets = sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                count=count,
                timeout=timeout,
                promisc=self.promisc,
                store=True
            )

            for packet in packets:
                self._process_packet(packet)

            return packets
        finally:
            self.stats['end_time'] = datetime.now()

    def load_pcap(self, filename: str) -> PacketList:
        """
        Load packets from PCAP file.

        Args:
            filename: Path to PCAP file

        Returns:
            PacketList of loaded packets
        """
        if not os.path.exists(filename):
            raise FileNotFoundError(f"PCAP file not found: {filename}")

        self.stats['start_time'] = datetime.now()
        packets = rdpcap(filename)

        for packet in packets:
            self._process_packet(packet)

        self.stats['end_time'] = datetime.now()
        return packets

    def save_pcap(self, filename: str, packets: Optional[List[Packet]] = None) -> None:
        """
        Save packets to PCAP file.

        Args:
            filename: Output PCAP filename
            packets: List of packets to save (None = all captured)
        """
        packets_to_save = packets if packets is not None else self.packets

        if not packets_to_save:
            print("No packets to save")
            return

        os.makedirs(os.path.dirname(filename) if os.path.dirname(filename) else '.', exist_ok=True)
        wrpcap(filename, packets_to_save)
        print(f"Saved {len(packets_to_save)} packets to {filename}")

    def get_packets(self) -> List[Packet]:
        """Get all captured packets."""
        return self.packets

    def get_stats(self) -> Dict[str, Any]:
        """Get capture statistics."""
        stats = self.stats.copy()

        if stats['start_time'] and stats['end_time']:
            duration = (stats['end_time'] - stats['start_time']).total_seconds()
            stats['duration_seconds'] = duration
            if duration > 0:
                stats['packets_per_second'] = stats['total_packets'] / duration
                stats['bytes_per_second'] = stats['total_bytes'] / duration

        return stats

    def clear_packets(self) -> None:
        """Clear stored packets and reset statistics."""
        self.packets.clear()
        self.stats = {
            'total_packets': 0,
            'total_bytes': 0,
            'start_time': None,
            'end_time': None,
            'protocols': defaultdict(int),
        }

    def filter_packets(self, filter_func: Callable[[Packet], bool]) -> List[Packet]:
        """
        Filter packets using custom function.

        Args:
            filter_func: Function that returns True for packets to keep

        Returns:
            List of filtered packets
        """
        return [pkt for pkt in self.packets if filter_func(pkt)]

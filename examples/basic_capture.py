#!/usr/bin/env python3
"""
Basic packet capture example.
Demonstrates simple packet capture and display.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.packet_capture import PacketCapture


def packet_callback(packet):
    """Process each captured packet."""
    print(f"Packet captured: {packet.summary()}")


def main():
    # List available interfaces
    print("Available interfaces:")
    interfaces = PacketCapture.list_interfaces()
    for i, iface in enumerate(interfaces):
        print(f"{i+1}. {iface}")

    # Create packet capture
    capture = PacketCapture(
        interface='eth0',  # Change to your interface
        bpf_filter='tcp port 80',  # Only HTTP traffic
    )

    # Add callback
    capture.add_callback(packet_callback)

    print("\nStarting packet capture (Ctrl+C to stop)...")
    print("Capturing HTTP traffic on eth0\n")

    try:
        # Capture 10 packets
        packets = capture.capture_sync(count=10)

        print(f"\nCaptured {len(packets)} packets")

        # Display statistics
        stats = capture.get_stats()
        print("\nStatistics:")
        print(f"Total packets: {stats['total_packets']}")
        print(f"Total bytes: {stats['total_bytes']}")
        print(f"Protocols: {dict(stats['protocols'])}")

    except KeyboardInterrupt:
        print("\nCapture stopped by user")
    except Exception as e:
        print(f"Error: {e}")


if __name__ == '__main__':
    main()

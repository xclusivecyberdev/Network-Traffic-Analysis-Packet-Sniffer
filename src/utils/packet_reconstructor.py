"""
TCP stream reconstruction and file extraction.
"""

from scapy.all import Packet, TCP, IP, Raw
from typing import Dict, Any, List, Optional, Tuple
from collections import defaultdict
import os


class TCPStream:
    """Represents a reconstructed TCP stream."""

    def __init__(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int):
        """Initialize TCP stream."""
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port

        self.forward_data = b''
        self.backward_data = b''
        self.packets = []
        self.complete = False

    def add_packet(self, packet: Packet, direction: str = 'forward') -> None:
        """Add packet to stream."""
        self.packets.append(packet)

        if packet.haslayer(Raw):
            data = bytes(packet[Raw].load)

            if direction == 'forward':
                self.forward_data += data
            else:
                self.backward_data += data

    def get_combined_data(self) -> bytes:
        """Get all stream data combined."""
        return self.forward_data + self.backward_data

    def to_dict(self) -> Dict[str, Any]:
        """Convert stream to dictionary."""
        return {
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'forward_bytes': len(self.forward_data),
            'backward_bytes': len(self.backward_data),
            'total_bytes': len(self.forward_data) + len(self.backward_data),
            'packet_count': len(self.packets),
            'complete': self.complete,
        }


class PacketReconstructor:
    """
    Reconstructs TCP streams and extracts transferred data/files.
    """

    def __init__(self):
        """Initialize packet reconstructor."""
        self.streams: Dict[str, TCPStream] = {}
        self.completed_streams: List[TCPStream] = []
        self.extracted_files = []

    def process_packet(self, packet: Packet) -> Optional[TCPStream]:
        """
        Process packet and update TCP streams.

        Args:
            packet: Scapy packet to process

        Returns:
            TCPStream object or None
        """
        if not packet.haslayer(TCP) or not packet.haslayer(IP):
            return None

        tcp_layer = packet[TCP]
        ip_layer = packet[IP]

        # Get stream key and direction
        stream_key, direction = self._get_stream_key(packet)

        # Create stream if it doesn't exist
        if stream_key not in self.streams:
            stream = TCPStream(
                ip_layer.src,
                ip_layer.dst,
                tcp_layer.sport,
                tcp_layer.dport
            )
            self.streams[stream_key] = stream
        else:
            stream = self.streams[stream_key]

        # Add packet to stream
        stream.add_packet(packet, direction)

        # Check for stream completion (FIN flag)
        if tcp_layer.flags & 0x01:  # FIN flag
            stream.complete = True
            self.completed_streams.append(stream)
            del self.streams[stream_key]

        return stream

    def _get_stream_key(self, packet: Packet) -> Tuple[str, str]:
        """
        Generate bidirectional stream key.

        Returns:
            Tuple of (stream_key, direction)
        """
        ip_layer = packet[IP]
        tcp_layer = packet[TCP]

        forward_key = f"{ip_layer.src}:{tcp_layer.sport}->{ip_layer.dst}:{tcp_layer.dport}"
        backward_key = f"{ip_layer.dst}:{tcp_layer.dport}->{ip_layer.src}:{tcp_layer.sport}"

        if forward_key in self.streams:
            return forward_key, 'forward'
        elif backward_key in self.streams:
            return backward_key, 'backward'
        else:
            return forward_key, 'forward'

    def get_stream(self, stream_key: str) -> Optional[TCPStream]:
        """Get specific TCP stream."""
        return self.streams.get(stream_key)

    def get_all_streams(self) -> List[TCPStream]:
        """Get all active and completed streams."""
        return list(self.streams.values()) + self.completed_streams

    def extract_http_objects(self, stream: TCPStream) -> List[Dict[str, Any]]:
        """
        Extract HTTP objects from TCP stream.

        Args:
            stream: TCPStream to analyze

        Returns:
            List of extracted HTTP objects
        """
        objects = []

        # Try to parse forward data (client -> server)
        forward_text = stream.forward_data.decode('utf-8', errors='ignore')

        # Try to parse backward data (server -> client)
        backward_text = stream.backward_data.decode('utf-8', errors='ignore')

        # Look for HTTP responses with content
        if 'HTTP/' in backward_text:
            # Simple extraction of HTTP responses
            parts = backward_text.split('\r\n\r\n', 1)
            if len(parts) == 2:
                headers, body = parts

                # Extract content type
                content_type = 'unknown'
                for line in headers.split('\r\n'):
                    if line.lower().startswith('content-type:'):
                        content_type = line.split(':', 1)[1].strip()
                        break

                objects.append({
                    'type': 'http_response',
                    'content_type': content_type,
                    'size': len(body),
                    'headers': headers,
                    'body_preview': body[:200],
                })

        return objects

    def save_stream_data(self, stream: TCPStream, output_dir: str = 'output/streams',
                         direction: str = 'both') -> List[str]:
        """
        Save stream data to file.

        Args:
            stream: TCPStream to save
            output_dir: Output directory
            direction: 'forward', 'backward', or 'both'

        Returns:
            List of saved file paths
        """
        os.makedirs(output_dir, exist_ok=True)
        saved_files = []

        stream_id = f"{stream.src_ip}_{stream.src_port}-{stream.dst_ip}_{stream.dst_port}"

        if direction in ['forward', 'both'] and stream.forward_data:
            forward_file = os.path.join(output_dir, f"{stream_id}_forward.bin")
            with open(forward_file, 'wb') as f:
                f.write(stream.forward_data)
            saved_files.append(forward_file)

        if direction in ['backward', 'both'] and stream.backward_data:
            backward_file = os.path.join(output_dir, f"{stream_id}_backward.bin")
            with open(backward_file, 'wb') as f:
                f.write(stream.backward_data)
            saved_files.append(backward_file)

        if direction == 'both':
            combined_file = os.path.join(output_dir, f"{stream_id}_combined.bin")
            with open(combined_file, 'wb') as f:
                f.write(stream.get_combined_data())
            saved_files.append(combined_file)

        return saved_files

    def get_statistics(self) -> Dict[str, Any]:
        """Get reconstruction statistics."""
        all_streams = self.get_all_streams()

        total_bytes = sum(
            len(s.forward_data) + len(s.backward_data)
            for s in all_streams
        )

        return {
            'active_streams': len(self.streams),
            'completed_streams': len(self.completed_streams),
            'total_streams': len(all_streams),
            'total_bytes_reconstructed': total_bytes,
            'extracted_files': len(self.extracted_files),
        }

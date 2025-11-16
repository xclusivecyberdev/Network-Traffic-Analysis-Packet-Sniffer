"""
Chart and visualization generation.
"""

import matplotlib.pyplot as plt
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
from typing import Dict, Any, List, Optional
import os


class ChartGenerator:
    """
    Generates various charts and visualizations for network traffic data.
    """

    def __init__(self, output_dir: str = 'output/charts'):
        """
        Initialize chart generator.

        Args:
            output_dir: Directory to save charts
        """
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def plot_protocol_distribution(self, protocol_data: Dict[str, int],
                                   output_file: str = 'protocol_distribution.png') -> str:
        """
        Create pie chart of protocol distribution.

        Args:
            protocol_data: Dictionary of protocol counts
            output_file: Output filename

        Returns:
            Path to generated chart
        """
        if not protocol_data:
            return ''

        plt.figure(figsize=(10, 8))
        protocols = list(protocol_data.keys())
        counts = list(protocol_data.values())

        plt.pie(counts, labels=protocols, autopct='%1.1f%%', startangle=90)
        plt.title('Protocol Distribution', fontsize=16, fontweight='bold')
        plt.axis('equal')

        output_path = os.path.join(self.output_dir, output_file)
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()

        return output_path

    def plot_bandwidth_over_time(self, bandwidth_data: List[Dict[str, Any]],
                                 output_file: str = 'bandwidth_over_time.png') -> str:
        """
        Create line chart of bandwidth usage over time.

        Args:
            bandwidth_data: List of bandwidth measurements
            output_file: Output filename

        Returns:
            Path to generated chart
        """
        if not bandwidth_data:
            return ''

        plt.figure(figsize=(14, 6))

        timestamps = [d['timestamp'] for d in bandwidth_data]
        bytes_per_sec = [d['bytes_per_second'] for d in bandwidth_data]
        packets_per_sec = [d['packets_per_second'] for d in bandwidth_data]

        # Normalize timestamps to start from 0
        start_time = timestamps[0]
        normalized_times = [t - start_time for t in timestamps]

        # Create subplots
        fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(14, 10))

        # Bytes per second
        ax1.plot(normalized_times, bytes_per_sec, 'b-', linewidth=2)
        ax1.set_xlabel('Time (seconds)', fontsize=12)
        ax1.set_ylabel('Bytes per Second', fontsize=12)
        ax1.set_title('Bandwidth Usage Over Time', fontsize=14, fontweight='bold')
        ax1.grid(True, alpha=0.3)

        # Packets per second
        ax2.plot(normalized_times, packets_per_sec, 'g-', linewidth=2)
        ax2.set_xlabel('Time (seconds)', fontsize=12)
        ax2.set_ylabel('Packets per Second', fontsize=12)
        ax2.set_title('Packet Rate Over Time', fontsize=14, fontweight='bold')
        ax2.grid(True, alpha=0.3)

        plt.tight_layout()

        output_path = os.path.join(self.output_dir, output_file)
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()

        return output_path

    def plot_top_talkers(self, top_talkers: List[Dict[str, Any]],
                        output_file: str = 'top_talkers.png') -> str:
        """
        Create bar chart of top talkers.

        Args:
            top_talkers: List of top talking IP pairs
            output_file: Output filename

        Returns:
            Path to generated chart
        """
        if not top_talkers:
            return ''

        plt.figure(figsize=(12, 8))

        labels = [f"{pair['ip_pair'][0]}\n↔\n{pair['ip_pair'][1]}"
                 for pair in top_talkers[:10]]
        bytes_data = [pair['bytes'] / 1024 / 1024 for pair in top_talkers[:10]]  # Convert to MB

        plt.barh(range(len(labels)), bytes_data, color='steelblue')
        plt.yticks(range(len(labels)), labels, fontsize=10)
        plt.xlabel('Data Transferred (MB)', fontsize=12)
        plt.title('Top 10 Conversations by Data Volume', fontsize=14, fontweight='bold')
        plt.grid(axis='x', alpha=0.3)

        plt.tight_layout()

        output_path = os.path.join(self.output_dir, output_file)
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()

        return output_path

    def plot_port_activity(self, port_data: Dict[str, List[tuple]],
                          output_file: str = 'port_activity.png') -> str:
        """
        Create bar charts for port activity.

        Args:
            port_data: Dictionary with source and destination port data
            output_file: Output filename

        Returns:
            Path to generated chart
        """
        if not port_data or not port_data.get('destination_ports'):
            return ''

        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))

        # Destination ports
        dst_ports = port_data['destination_ports'][:10]
        ports = [str(p[0]) for p in dst_ports]
        counts = [p[1] for p in dst_ports]

        ax1.bar(range(len(ports)), counts, color='coral')
        ax1.set_xticks(range(len(ports)))
        ax1.set_xticklabels(ports, rotation=45)
        ax1.set_xlabel('Port Number', fontsize=12)
        ax1.set_ylabel('Packet Count', fontsize=12)
        ax1.set_title('Top 10 Destination Ports', fontsize=14, fontweight='bold')
        ax1.grid(axis='y', alpha=0.3)

        # Source ports
        src_ports = port_data['source_ports'][:10]
        ports = [str(p[0]) for p in src_ports]
        counts = [p[1] for p in src_ports]

        ax2.bar(range(len(ports)), counts, color='lightblue')
        ax2.set_xticks(range(len(ports)))
        ax2.set_xticklabels(ports, rotation=45)
        ax2.set_xlabel('Port Number', fontsize=12)
        ax2.set_ylabel('Packet Count', fontsize=12)
        ax2.set_title('Top 10 Source Ports', fontsize=14, fontweight='bold')
        ax2.grid(axis='y', alpha=0.3)

        plt.tight_layout()

        output_path = os.path.join(self.output_dir, output_file)
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()

        return output_path

    def plot_packet_size_distribution(self, packet_sizes: List[int],
                                      output_file: str = 'packet_size_distribution.png') -> str:
        """
        Create histogram of packet size distribution.

        Args:
            packet_sizes: List of packet sizes
            output_file: Output filename

        Returns:
            Path to generated chart
        """
        if not packet_sizes:
            return ''

        plt.figure(figsize=(12, 6))

        plt.hist(packet_sizes, bins=50, color='purple', alpha=0.7, edgecolor='black')
        plt.xlabel('Packet Size (bytes)', fontsize=12)
        plt.ylabel('Frequency', fontsize=12)
        plt.title('Packet Size Distribution', fontsize=14, fontweight='bold')
        plt.grid(axis='y', alpha=0.3)

        output_path = os.path.join(self.output_dir, output_file)
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()

        return output_path

    def generate_all_charts(self, statistics: Dict[str, Any],
                           bandwidth_data: List[Dict[str, Any]],
                           top_talkers: List[Dict[str, Any]],
                           port_data: Dict[str, List[tuple]],
                           packet_sizes: List[int]) -> Dict[str, str]:
        """
        Generate all available charts.

        Returns:
            Dictionary mapping chart type to file path
        """
        charts = {}

        if 'protocol_distribution' in statistics:
            path = self.plot_protocol_distribution(statistics['protocol_distribution'])
            if path:
                charts['protocol_distribution'] = path

        if bandwidth_data:
            path = self.plot_bandwidth_over_time(bandwidth_data)
            if path:
                charts['bandwidth_over_time'] = path

        if top_talkers:
            path = self.plot_top_talkers(top_talkers)
            if path:
                charts['top_talkers'] = path

        if port_data:
            path = self.plot_port_activity(port_data)
            if path:
                charts['port_activity'] = path

        if packet_sizes:
            path = self.plot_packet_size_distribution(packet_sizes)
            if path:
                charts['packet_size_distribution'] = path

        return charts

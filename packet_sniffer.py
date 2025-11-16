#!/usr/bin/env python3
"""
Advanced Network Traffic Analysis & Packet Sniffer
Main application entry point.
"""

import argparse
import sys
import os
import signal

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from core.packet_capture import PacketCapture
from core.packet_processor import PacketProcessor
from core.config import Config
from protocols.protocol_detector import ProtocolDetector
from analysis.statistics import TrafficStatistics
from analysis.flow_analyzer import FlowAnalyzer
from detection.anomaly_detector import AnomalyDetector
from detection.exfiltration_detector import ExfiltrationDetector
from detection.threat_intelligence import ThreatIntelligence
from visualization.chart_generator import ChartGenerator
from visualization.live_dashboard import LiveDashboard
from utils.geoip import GeoIPLookup
from utils.packet_reconstructor import PacketReconstructor
from utils.bandwidth_monitor import BandwidthMonitor
from utils.exporter import DataExporter

from rich.console import Console
from rich.table import Table
from rich import print as rprint
import time


class PacketSniffer:
    """Main packet sniffer application."""

    def __init__(self, args):
        """Initialize packet sniffer with arguments."""
        self.args = args
        self.console = Console()
        self.running = False

        # Initialize components
        self.config = Config(args.config if hasattr(args, 'config') else None)
        self.capture = PacketCapture(
            interface=args.interface if hasattr(args, 'interface') else None,
            bpf_filter=args.filter if hasattr(args, 'filter') else None,
        )
        self.processor = PacketProcessor()
        self.protocol_detector = ProtocolDetector()
        self.statistics = TrafficStatistics()
        self.flow_analyzer = FlowAnalyzer()
        self.anomaly_detector = AnomalyDetector()
        self.exfiltration_detector = ExfiltrationDetector()
        self.threat_intel = ThreatIntelligence()
        self.bandwidth_monitor = BandwidthMonitor()
        self.packet_reconstructor = PacketReconstructor()
        self.exporter = DataExporter(args.output if hasattr(args, 'output') else 'output')
        self.chart_generator = ChartGenerator()

        # GeoIP (optional)
        self.geoip = None
        if hasattr(args, 'geoip') and args.geoip:
            geoip_db = self.config.get('geoip', 'database_path', 'data/GeoLite2-City.mmdb')
            if os.path.exists(geoip_db):
                self.geoip = GeoIPLookup(geoip_db)

        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _signal_handler(self, signum, frame):
        """Handle interrupt signals."""
        self.console.print("\n[yellow]Stopping capture...[/yellow]")
        self.running = False
        self.capture.stop_capture()

    def _packet_callback(self, packet):
        """Process each captured packet."""
        # Process packet
        packet_info = self.processor.process_packet(packet)

        # Update statistics
        self.statistics.process_packet(packet)

        # Analyze protocols
        self.protocol_detector.analyze_packet(packet)

        # Flow analysis
        self.flow_analyzer.process_packet(packet)

        # Security detection
        if self.args.detect_threats:
            anomalies = self.anomaly_detector.analyze_packet(packet)
            if anomalies and self.args.verbose:
                for anomaly in anomalies:
                    self.console.print(f"[red]ALERT: {anomaly.get('description')}[/red]")

        if self.args.detect_exfiltration:
            exfil_alerts = self.exfiltration_detector.analyze_packet(packet)
            if exfil_alerts and self.args.verbose:
                for alert in exfil_alerts:
                    self.console.print(f"[red]EXFILTRATION: {alert.get('description')}[/red]")

        # Bandwidth monitoring
        if packet.haslayer('IP'):
            self.bandwidth_monitor.add_packet(
                len(packet),
                packet['IP'].src,
                packet['IP'].dst
            )

        # Packet reconstruction
        if self.args.reconstruct:
            self.packet_reconstructor.process_packet(packet)

        # Verbose output
        if self.args.verbose and packet_info:
            self.console.print(f"[cyan]{packet.summary()}[/cyan]")

    def run_live_capture(self):
        """Run live packet capture."""
        self.console.print(f"\n[bold green]Starting live capture on {self.args.interface}[/bold green]")

        if self.args.filter:
            self.console.print(f"[yellow]BPF Filter: {self.args.filter}[/yellow]")

        self.console.print("[yellow]Press Ctrl+C to stop[/yellow]\n")

        # Register callback
        self.capture.add_callback(self._packet_callback)

        # Start capture
        self.running = True
        self.capture.start_capture(
            count=self.args.count if hasattr(self.args, 'count') else 0,
            timeout=self.args.timeout if hasattr(self.args, 'timeout') else None
        )

        # Live dashboard or simple monitoring
        if self.args.dashboard:
            dashboard = LiveDashboard()
            dashboard.display_live(lambda: self.statistics.get_summary())
        else:
            # Simple monitoring loop
            try:
                while self.running and self.capture.is_capturing:
                    time.sleep(1)
                    if self.args.stats:
                        stats = self.statistics.get_summary()
                        self.console.print(
                            f"Packets: {stats['total_packets']} | "
                            f"Bytes: {stats['total_bytes']} | "
                            f"Rate: {stats.get('packets_per_second', 0):.2f} pkt/s"
                        )
            except KeyboardInterrupt:
                pass

        self.capture.stop_capture()
        self._generate_report()

    def analyze_pcap(self):
        """Analyze PCAP file."""
        if not os.path.exists(self.args.file):
            self.console.print(f"[red]Error: File not found: {self.args.file}[/red]")
            return

        self.console.print(f"\n[bold green]Analyzing PCAP file: {self.args.file}[/bold green]\n")

        # Load packets
        packets = self.capture.load_pcap(self.args.file)
        self.console.print(f"[cyan]Loaded {len(packets)} packets[/cyan]\n")

        # Process each packet
        for i, packet in enumerate(packets):
            self._packet_callback(packet)

            if (i + 1) % 1000 == 0:
                self.console.print(f"[yellow]Processed {i + 1} packets...[/yellow]")

        self.console.print(f"\n[green]Analysis complete![/green]\n")
        self._generate_report()

    def _generate_report(self):
        """Generate analysis report."""
        self.console.print("\n[bold cyan]═══ Analysis Report ═══[/bold cyan]\n")

        # General statistics
        stats = self.statistics.get_summary()
        stats_table = Table(title="General Statistics", show_header=True)
        stats_table.add_column("Metric", style="cyan")
        stats_table.add_column("Value", style="green", justify="right")

        stats_table.add_row("Total Packets", f"{stats['total_packets']:,}")
        stats_table.add_row("Total Bytes", f"{stats['total_bytes']:,} ({stats['total_bytes'] / 1024 / 1024:.2f} MB)")
        stats_table.add_row("Duration", f"{stats.get('duration_seconds', 0):.2f} seconds")
        stats_table.add_row("Packets/sec", f"{stats.get('packets_per_second', 0):.2f}")
        stats_table.add_row("Unique IPs", f"{stats['unique_src_ips'] + stats['unique_dst_ips']}")

        self.console.print(stats_table)

        # Protocol statistics
        protocol_stats = self.protocol_detector.get_protocol_statistics()
        if any(protocol_stats.values()):
            protocol_table = Table(title="Protocol Distribution", show_header=True)
            protocol_table.add_column("Protocol", style="cyan")
            protocol_table.add_column("Count", style="green", justify="right")

            for protocol, count in sorted(protocol_stats.items(), key=lambda x: x[1], reverse=True):
                if count > 0:
                    protocol_table.add_row(protocol.upper(), f"{count:,}")

            self.console.print(protocol_table)

        # Security alerts
        if self.args.detect_threats:
            alert_summary = self.anomaly_detector.get_alert_summary()
            if alert_summary['total_alerts'] > 0:
                self.console.print(f"\n[red bold]Security Alerts: {alert_summary['total_alerts']}[/red bold]")
                self.console.print(f"  Critical: {alert_summary['critical_count']}")
                self.console.print(f"  High: {alert_summary['high_count']}")
                self.console.print(f"  Medium: {alert_summary['medium_count']}")

        if self.args.detect_exfiltration:
            exfil_summary = self.exfiltration_detector.get_summary()
            if exfil_summary['total_alerts'] > 0:
                self.console.print(f"\n[red bold]Exfiltration Alerts: {exfil_summary['total_alerts']}[/red bold]")

        # Export results
        if self.args.export:
            self._export_results(stats)

        # Generate visualizations
        if self.args.visualize:
            self._generate_visualizations(stats)

    def _export_results(self, stats):
        """Export analysis results."""
        self.console.print("\n[bold cyan]Exporting results...[/bold cyan]")

        # Export statistics
        if 'json' in self.args.export_format:
            self.exporter.export_to_json(stats, 'statistics.json')

        if 'csv' in self.args.export_format:
            # Export top talkers
            top_talkers = self.statistics.get_top_talkers()
            if top_talkers:
                self.exporter.export_to_csv(top_talkers, 'top_talkers.csv')

        # Export alerts
        if self.args.detect_threats:
            alerts = self.anomaly_detector.get_alerts()
            if alerts:
                self.exporter.export_alerts(alerts, 'security_alerts.json')

        # Export text report
        self.exporter.export_statistics_report(stats, 'report.txt')

        self.console.print("[green]Export complete![/green]")

    def _generate_visualizations(self, stats):
        """Generate visualizations."""
        self.console.print("\n[bold cyan]Generating visualizations...[/bold cyan]")

        # Generate charts
        charts = self.chart_generator.generate_all_charts(
            statistics=stats,
            bandwidth_data=self.statistics.get_bandwidth_over_time(),
            top_talkers=self.statistics.get_top_talkers(),
            port_data=self.statistics.get_top_ports(),
            packet_sizes=self.statistics.packet_sizes
        )

        # Generate HTML report
        if self.args.html_report:
            self.exporter.export_html_report(
                statistics=stats,
                alerts=self.anomaly_detector.get_alerts() if self.args.detect_threats else None,
                charts=charts,
                filename='report.html'
            )

        self.console.print(f"[green]Generated {len(charts)} charts![/green]")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Advanced Network Traffic Analysis & Packet Sniffer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Live capture on interface
  sudo python packet_sniffer.py -i eth0 --live

  # Analyze PCAP file
  python packet_sniffer.py -f capture.pcap --analyze

  # Live capture with filtering
  sudo python packet_sniffer.py -i eth0 --live --filter "tcp port 80"

  # Full analysis with visualizations
  python packet_sniffer.py -f traffic.pcap --stats --visualize --export

  # Security monitoring
  sudo python packet_sniffer.py -i eth0 --live --detect-threats --detect-exfiltration
        """
    )

    # Input options
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument('-i', '--interface', help='Network interface to capture from')
    input_group.add_argument('-f', '--file', help='PCAP file to analyze')

    # Capture options
    parser.add_argument('--filter', help='BPF filter string')
    parser.add_argument('-c', '--count', type=int, help='Number of packets to capture')
    parser.add_argument('-t', '--timeout', type=int, help='Capture timeout in seconds')

    # Analysis options
    parser.add_argument('--live', action='store_true', help='Live capture mode')
    parser.add_argument('--analyze', action='store_true', help='Analyze PCAP file')
    parser.add_argument('--stats', action='store_true', help='Show statistics')
    parser.add_argument('--dashboard', action='store_true', help='Show live dashboard')

    # Detection options
    parser.add_argument('--detect-threats', action='store_true', help='Enable threat detection')
    parser.add_argument('--detect-exfiltration', action='store_true', help='Enable exfiltration detection')

    # Feature options
    parser.add_argument('--reconstruct', action='store_true', help='Reconstruct TCP streams')
    parser.add_argument('--geoip', action='store_true', help='Enable GeoIP lookups')

    # Output options
    parser.add_argument('-o', '--output', default='output', help='Output directory')
    parser.add_argument('--export', action='store_true', help='Export results')
    parser.add_argument('--export-format', nargs='+', default=['json'], choices=['json', 'csv'], help='Export formats')
    parser.add_argument('--visualize', action='store_true', help='Generate visualizations')
    parser.add_argument('--html-report', action='store_true', help='Generate HTML report')

    # Other options
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--config', help='Configuration file')

    args = parser.parse_args()

    # Check for root privileges if live capture
    if args.live and os.geteuid() != 0:
        print("Error: Live packet capture requires root privileges")
        print("Please run with sudo: sudo python packet_sniffer.py ...")
        sys.exit(1)

    # Create and run sniffer
    sniffer = PacketSniffer(args)

    if args.live:
        sniffer.run_live_capture()
    elif args.file:
        sniffer.analyze_pcap()


if __name__ == '__main__':
    main()

"""
Live traffic monitoring dashboard using Rich library.
"""

from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.layout import Layout
from rich.panel import Panel
from rich.text import Text
from typing import Dict, Any, Optional
import time


class LiveDashboard:
    """
    Live terminal dashboard for real-time traffic monitoring.
    """

    def __init__(self):
        """Initialize live dashboard."""
        self.console = Console()
        self.stats = {}
        self.start_time = time.time()

    def create_layout(self) -> Layout:
        """Create dashboard layout."""
        layout = Layout()

        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body"),
            Layout(name="footer", size=3)
        )

        layout["body"].split_row(
            Layout(name="left"),
            Layout(name="right")
        )

        return layout

    def generate_header(self) -> Panel:
        """Generate dashboard header."""
        duration = time.time() - self.start_time
        header_text = Text()
        header_text.append("Network Traffic Analysis Dashboard", style="bold cyan")
        header_text.append(f" | Duration: {duration:.1f}s", style="bold yellow")

        return Panel(header_text, style="bold blue")

    def generate_stats_table(self, stats: Dict[str, Any]) -> Table:
        """Generate statistics table."""
        table = Table(title="Traffic Statistics", show_header=True, header_style="bold magenta")

        table.add_column("Metric", style="cyan", width=30)
        table.add_column("Value", style="green", justify="right")

        table.add_row("Total Packets", f"{stats.get('total_packets', 0):,}")
        table.add_row("Total Bytes", f"{stats.get('total_bytes', 0):,}")
        table.add_row("Packets/sec", f"{stats.get('packets_per_second', 0):.2f}")
        table.add_row("Bytes/sec", f"{stats.get('bytes_per_second', 0):.2f}")
        table.add_row("Avg Packet Size", f"{stats.get('average_packet_size', 0):.2f}")
        table.add_row("Unique IPs", f"{stats.get('unique_src_ips', 0) + stats.get('unique_dst_ips', 0)}")

        return table

    def generate_protocol_table(self, protocol_dist: Dict[str, int]) -> Table:
        """Generate protocol distribution table."""
        table = Table(title="Protocol Distribution", show_header=True, header_style="bold magenta")

        table.add_column("Protocol", style="cyan")
        table.add_column("Count", style="green", justify="right")
        table.add_column("Percentage", style="yellow", justify="right")

        if protocol_dist:
            total = sum(protocol_dist.values())
            for protocol, count in sorted(protocol_dist.items(), key=lambda x: x[1], reverse=True):
                percentage = (count / total * 100) if total > 0 else 0
                table.add_row(protocol, f"{count:,}", f"{percentage:.1f}%")

        return table

    def display_summary(self, stats: Dict[str, Any]) -> None:
        """Display static summary."""
        self.console.print("\n[bold cyan]═══ Traffic Analysis Summary ═══[/bold cyan]\n")

        # General statistics
        general_table = Table(show_header=False, box=None)
        general_table.add_column("Metric", style="cyan")
        general_table.add_column("Value", style="green", justify="right")

        general_table.add_row("Total Packets", f"{stats.get('total_packets', 0):,}")
        general_table.add_row("Total Bytes", f"{stats.get('total_bytes', 0):,} ({stats.get('total_bytes', 0) / 1024 / 1024:.2f} MB)")
        general_table.add_row("Duration", f"{stats.get('duration_seconds', 0):.2f} seconds")
        general_table.add_row("Packets/sec", f"{stats.get('packets_per_second', 0):.2f}")
        general_table.add_row("Bytes/sec", f"{stats.get('bytes_per_second', 0):.2f}")

        self.console.print(Panel(general_table, title="General Statistics", border_style="blue"))

        # Protocol distribution
        if 'protocol_distribution' in stats:
            protocol_table = self.generate_protocol_table(stats['protocol_distribution'])
            self.console.print(protocol_table)

    def display_live(self, get_stats_func, update_interval: float = 1.0) -> None:
        """
        Display live updating dashboard.

        Args:
            get_stats_func: Function that returns current statistics
            update_interval: Update interval in seconds
        """
        layout = self.create_layout()

        with Live(layout, refresh_per_second=1, screen=False):
            while True:
                try:
                    stats = get_stats_func()

                    layout["header"].update(self.generate_header())
                    layout["left"].update(self.generate_stats_table(stats))
                    layout["right"].update(
                        self.generate_protocol_table(stats.get('protocol_distribution', {}))
                    )
                    layout["footer"].update(
                        Panel("[yellow]Press Ctrl+C to stop[/yellow]", style="bold red")
                    )

                    time.sleep(update_interval)
                except KeyboardInterrupt:
                    break

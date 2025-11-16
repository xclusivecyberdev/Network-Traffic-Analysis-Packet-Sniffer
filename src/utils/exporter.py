"""
Data export functionality for various formats.
"""

import json
import csv
import os
from typing import Dict, Any, List
from datetime import datetime


class DataExporter:
    """
    Exports analysis data to various formats.
    """

    def __init__(self, output_dir: str = 'output'):
        """
        Initialize data exporter.

        Args:
            output_dir: Default output directory
        """
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def export_to_json(self, data: Any, filename: str = None) -> str:
        """
        Export data to JSON format.

        Args:
            data: Data to export
            filename: Output filename (auto-generated if None)

        Returns:
            Path to exported file
        """
        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'export_{timestamp}.json'

        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2, default=str)

        print(f"Exported to JSON: {filepath}")
        return filepath

    def export_to_csv(self, data: List[Dict[str, Any]], filename: str = None) -> str:
        """
        Export data to CSV format.

        Args:
            data: List of dictionaries to export
            filename: Output filename (auto-generated if None)

        Returns:
            Path to exported file
        """
        if not data:
            print("No data to export")
            return ''

        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'export_{timestamp}.csv'

        filepath = os.path.join(self.output_dir, filename)

        # Get all unique keys from all dictionaries
        fieldnames = set()
        for item in data:
            fieldnames.update(item.keys())
        fieldnames = sorted(list(fieldnames))

        with open(filepath, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(data)

        print(f"Exported to CSV: {filepath}")
        return filepath

    def export_statistics_report(self, statistics: Dict[str, Any],
                                filename: str = None) -> str:
        """
        Export comprehensive statistics report.

        Args:
            statistics: Statistics dictionary
            filename: Output filename (auto-generated if None)

        Returns:
            Path to exported file
        """
        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'statistics_report_{timestamp}.txt'

        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("NETWORK TRAFFIC ANALYSIS REPORT\n")
            f.write("=" * 80 + "\n\n")

            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")

            # General statistics
            f.write("GENERAL STATISTICS\n")
            f.write("-" * 80 + "\n")
            for key, value in statistics.items():
                if not isinstance(value, (dict, list)):
                    f.write(f"{key:30s}: {value}\n")

            f.write("\n")

            # Protocol distribution
            if 'protocol_distribution' in statistics:
                f.write("PROTOCOL DISTRIBUTION\n")
                f.write("-" * 80 + "\n")
                for protocol, count in statistics['protocol_distribution'].items():
                    f.write(f"{protocol:20s}: {count:10d}\n")
                f.write("\n")

            # Additional sections
            for key, value in statistics.items():
                if isinstance(value, dict) and key != 'protocol_distribution':
                    f.write(f"\n{key.upper().replace('_', ' ')}\n")
                    f.write("-" * 80 + "\n")
                    for subkey, subvalue in value.items():
                        f.write(f"{str(subkey):30s}: {subvalue}\n")

        print(f"Exported statistics report: {filepath}")
        return filepath

    def export_alerts(self, alerts: List[Dict[str, Any]],
                     filename: str = None, format: str = 'json') -> str:
        """
        Export security alerts.

        Args:
            alerts: List of alert dictionaries
            filename: Output filename
            format: Export format ('json' or 'csv')

        Returns:
            Path to exported file
        """
        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'alerts_{timestamp}.{format}'

        if format == 'json':
            return self.export_to_json(alerts, filename)
        elif format == 'csv':
            return self.export_to_csv(alerts, filename)
        else:
            raise ValueError(f"Unsupported format: {format}")

    def export_html_report(self, statistics: Dict[str, Any],
                          alerts: List[Dict[str, Any]] = None,
                          charts: Dict[str, str] = None,
                          filename: str = None) -> str:
        """
        Export HTML report with statistics and visualizations.

        Args:
            statistics: Statistics dictionary
            alerts: List of alerts
            charts: Dictionary mapping chart names to file paths
            filename: Output filename

        Returns:
            Path to exported file
        """
        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'report_{timestamp}.html'

        filepath = os.path.join(self.output_dir, filename)

        html_content = """
<!DOCTYPE html>
<html>
<head>
    <title>Network Traffic Analysis Report</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 20px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            border-bottom: 2px solid #4CAF50;
            padding-bottom: 10px;
        }
        h2 {
            color: #4CAF50;
            margin-top: 30px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        th {
            background-color: #4CAF50;
            color: white;
        }
        tr:hover {
            background-color: #f5f5f5;
        }
        .alert {
            padding: 15px;
            margin: 10px 0;
            border-left: 5px solid;
        }
        .alert-critical {
            background-color: #ffebee;
            border-color: #f44336;
        }
        .alert-high {
            background-color: #fff3e0;
            border-color: #ff9800;
        }
        .alert-medium {
            background-color: #fff9c4;
            border-color: #ffc107;
        }
        .chart {
            margin: 20px 0;
            text-align: center;
        }
        .chart img {
            max-width: 100%;
            height: auto;
            border: 1px solid #ddd;
            border-radius: 4px;
            padding: 5px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Network Traffic Analysis Report</h1>
        <p><strong>Generated:</strong> """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>

        <h2>General Statistics</h2>
        <table>
            <tr><th>Metric</th><th>Value</th></tr>
"""

        # Add general statistics
        for key, value in statistics.items():
            if not isinstance(value, (dict, list)):
                html_content += f"            <tr><td>{key.replace('_', ' ').title()}</td><td>{value}</td></tr>\n"

        html_content += """
        </table>
"""

        # Add protocol distribution
        if 'protocol_distribution' in statistics:
            html_content += """
        <h2>Protocol Distribution</h2>
        <table>
            <tr><th>Protocol</th><th>Count</th></tr>
"""
            for protocol, count in statistics['protocol_distribution'].items():
                html_content += f"            <tr><td>{protocol}</td><td>{count}</td></tr>\n"

            html_content += """
        </table>
"""

        # Add charts
        if charts:
            html_content += """
        <h2>Visualizations</h2>
"""
            for chart_name, chart_path in charts.items():
                html_content += f"""
        <div class="chart">
            <h3>{chart_name.replace('_', ' ').title()}</h3>
            <img src="{os.path.basename(chart_path)}" alt="{chart_name}">
        </div>
"""

        # Add alerts
        if alerts:
            html_content += """
        <h2>Security Alerts</h2>
"""
            for alert in alerts[:50]:  # Limit to 50 alerts
                severity = alert.get('severity', 'medium')
                alert_class = f"alert-{severity}"
                html_content += f"""
        <div class="alert {alert_class}">
            <strong>{alert.get('type', 'Unknown').replace('_', ' ').title()}</strong> -
            Severity: {severity.upper()}<br>
            {alert.get('description', 'No description')}
        </div>
"""

        html_content += """
    </div>
</body>
</html>
"""

        with open(filepath, 'w') as f:
            f.write(html_content)

        print(f"Exported HTML report: {filepath}")
        return filepath

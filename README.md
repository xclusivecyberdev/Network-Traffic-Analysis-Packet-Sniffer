# Advanced Network Traffic Analysis & Packet Sniffer

A comprehensive Python-based packet analysis tool using Scapy for real-time network traffic monitoring, protocol analysis, security detection, and network forensics.

## Features

### Core Capabilities
- **Real-time Packet Capture**: Live network traffic monitoring with configurable interfaces
- **Multi-Protocol Support**: Deep packet inspection for HTTP, HTTPS, DNS, FTP, and more
- **PCAP File Analysis**: Import and analyze previously captured network traffic

### Analysis & Visualization
- **Traffic Statistics**: Comprehensive statistics on protocols, bandwidth, and packet flows
- **Visual Dashboards**: Interactive charts and graphs for traffic patterns
- **Bandwidth Monitoring**: Real-time and historical bandwidth usage tracking
- **Geo-IP Mapping**: Geographic visualization of network connections

### Security Features
- **Suspicious Pattern Detection**: Identify potential security threats and anomalies
- **Data Exfiltration Detection**: Monitor for unusual data transfers
- **Protocol Anomaly Detection**: Detect protocol violations and unusual behavior

### Advanced Features
- **Packet Reconstruction**: Reassemble TCP streams and extract transferred files
- **Advanced Filtering**: BPF filters and custom packet filtering rules
- **Multiple Export Formats**: JSON, CSV, PCAP, and detailed reports
- **Educational Mode**: Built-in documentation and protocol explanations

## Requirements

- Python 3.8+
- Linux/macOS/Windows with administrative/root privileges for packet capture
- Network interface with promiscuous mode support

## Installation

```bash
# Clone the repository
git clone https://github.com/xclusivecyberdev/Network-Traffic-Analysis-Packet-Sniffer.git
cd Network-Traffic-Analysis-Packet-Sniffer

# Install dependencies
pip install -r requirements.txt

# Download GeoIP database (optional, for geo-location features)
python src/utils/setup_geoip.py
```

## Quick Start

```bash
# Start real-time packet capture (requires root/admin)
sudo python packet_sniffer.py --interface eth0 --live

# Analyze PCAP file
python packet_sniffer.py --file capture.pcap --analyze

# Monitor with filtering
sudo python packet_sniffer.py --interface eth0 --filter "tcp port 80"

# Generate statistics and visualizations
python packet_sniffer.py --file capture.pcap --stats --visualize
```

## Usage Examples

### Real-time HTTP/HTTPS Traffic Monitoring
```bash
sudo python packet_sniffer.py --interface wlan0 --protocols http,https --live
```

### DNS Query Analysis
```bash
python packet_sniffer.py --file traffic.pcap --protocols dns --export dns_queries.json
```

### Suspicious Activity Detection
```bash
sudo python packet_sniffer.py --interface eth0 --detect-threats --monitor-exfiltration
```

### Bandwidth Analysis with Visualization
```bash
python packet_sniffer.py --file capture.pcap --bandwidth --visualize --output report.html
```

## Documentation

Comprehensive documentation is available in the `docs/` directory:

- [Installation Guide](docs/installation.md)
- [User Guide](docs/user_guide.md)
- [Protocol Analysis](docs/protocols.md)
- [Security Detection](docs/security_detection.md)
- [API Reference](docs/api_reference.md)
- [Network Protocols Tutorial](docs/educational/protocols_tutorial.md)

## Project Structure

```
.
├── src/
│   ├── core/           # Core packet capture and processing
│   ├── protocols/      # Protocol-specific analyzers
│   ├── analysis/       # Traffic analysis and statistics
│   ├── detection/      # Security and anomaly detection
│   ├── visualization/  # Data visualization modules
│   └── utils/          # Utility functions and helpers
├── docs/               # Documentation and tutorials
├── examples/           # Example scripts and use cases
├── tests/              # Unit and integration tests
└── packet_sniffer.py   # Main application entry point
```

## Legal and Ethical Considerations

**IMPORTANT**: This tool is designed for:
- Authorized security testing and penetration testing
- Network administration and troubleshooting
- Educational purposes and cybersecurity training
- CTF competitions and security research
- Defensive security monitoring

**You must**:
- Only use on networks you own or have explicit permission to monitor
- Comply with all applicable laws and regulations
- Respect privacy and data protection requirements
- Use for legitimate security and educational purposes only

Unauthorized network monitoring or packet capture may be illegal in your jurisdiction.

## Contributing

Contributions are welcome! Please read our contributing guidelines and submit pull requests.

## License

MIT License - See LICENSE file for details

## Disclaimer

This tool is provided for educational and authorized security testing purposes only. Users are responsible for ensuring compliance with all applicable laws and regulations. The authors assume no liability for misuse or damage caused by this tool.

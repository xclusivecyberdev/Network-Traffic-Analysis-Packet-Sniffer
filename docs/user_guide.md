# User Guide - Network Traffic Analysis Tool

## Table of Contents
1. [Installation](#installation)
2. [Quick Start](#quick-start)
3. [Command Line Usage](#command-line-usage)
4. [Features Guide](#features-guide)
5. [Common Use Cases](#common-use-cases)
6. [Troubleshooting](#troubleshooting)

## Installation

### Prerequisites

- Python 3.8 or higher
- Root/Administrator privileges (for live capture)
- Linux, macOS, or Windows

### Install Dependencies

```bash
# Clone the repository
git clone https://github.com/xclusivecyberdev/Network-Traffic-Analysis-Packet-Sniffer.git
cd Network-Traffic-Analysis-Packet-Sniffer

# Install required packages
pip install -r requirements.txt

# Optional: Download GeoIP database
python src/utils/setup_geoip.py
```

### Verify Installation

```bash
# Check help
python packet_sniffer.py --help

# List available network interfaces
python packet_sniffer.py -i eth0 --help
```

## Quick Start

### 1. Analyze a PCAP File

```bash
# Basic analysis
python packet_sniffer.py -f capture.pcap --analyze --stats

# With visualizations
python packet_sniffer.py -f capture.pcap --analyze --visualize --export

# Full analysis with threat detection
python packet_sniffer.py -f capture.pcap --analyze --detect-threats --detect-exfiltration --visualize
```

### 2. Live Packet Capture

```bash
# Basic live capture (requires root)
sudo python packet_sniffer.py -i eth0 --live

# Capture with filtering
sudo python packet_sniffer.py -i eth0 --live --filter "tcp port 80 or tcp port 443"

# Live capture with dashboard
sudo python packet_sniffer.py -i eth0 --live --dashboard --stats
```

### 3. Security Monitoring

```bash
# Monitor for threats
sudo python packet_sniffer.py -i eth0 --live --detect-threats --detect-exfiltration -v

# Export security alerts
sudo python packet_sniffer.py -i eth0 --live --detect-threats --export
```

## Command Line Usage

### Input Options

```bash
-i, --interface INTERFACE   # Network interface to capture from
-f, --file FILE            # PCAP file to analyze
```

### Capture Options

```bash
--filter FILTER            # BPF filter (e.g., "tcp port 80")
-c, --count COUNT         # Number of packets to capture
-t, --timeout TIMEOUT     # Capture timeout in seconds
```

### Analysis Modes

```bash
--live                    # Live capture mode
--analyze                 # Analyze PCAP file
--stats                   # Show statistics
--dashboard               # Show live dashboard
```

### Detection Features

```bash
--detect-threats          # Enable threat detection
--detect-exfiltration    # Enable exfiltration detection
--reconstruct            # Reconstruct TCP streams
--geoip                  # Enable GeoIP lookups
```

### Output Options

```bash
-o, --output DIR          # Output directory
--export                  # Export results
--export-format FORMAT    # json, csv (default: json)
--visualize              # Generate visualizations
--html-report            # Generate HTML report
```

### Other Options

```bash
-v, --verbose            # Verbose output
--config FILE            # Configuration file
```

## Features Guide

### BPF Filtering

Berkeley Packet Filter (BPF) allows you to capture specific traffic:

```bash
# HTTP traffic only
--filter "tcp port 80"

# HTTPS traffic only
--filter "tcp port 443"

# DNS queries
--filter "udp port 53"

# Specific host
--filter "host 192.168.1.100"

# Multiple conditions
--filter "tcp port 80 or tcp port 443"

# Exclude traffic
--filter "not port 22"
```

### Protocol Analysis

The tool automatically analyzes:

- **HTTP/HTTPS**: Requests, responses, URLs, headers
- **DNS**: Queries, responses, tunneling detection
- **FTP**: Commands, credentials, file transfers
- **SSH**: Version detection, brute force attempts
- **TCP/UDP/ICMP**: Connection tracking, flow analysis

### Threat Detection

#### Anomaly Detection
- Port scanning
- SYN floods
- ICMP floods
- Suspicious port usage
- Connection anomalies
- Fragmentation attacks

#### Data Exfiltration Detection
- Large data transfers
- DNS tunneling
- Beaconing behavior
- Unusual protocol usage

### Visualization

Generated charts include:
- Protocol distribution (pie chart)
- Bandwidth over time (line chart)
- Top talkers (bar chart)
- Port activity (bar chart)
- Packet size distribution (histogram)

### Export Formats

#### JSON
```json
{
  "total_packets": 1000,
  "total_bytes": 1500000,
  "protocol_distribution": {
    "TCP": 800,
    "UDP": 150,
    "ICMP": 50
  }
}
```

#### CSV
```csv
ip_pair,bytes,packets
"('192.168.1.10', '8.8.8.8')",1048576,1024
```

#### HTML Report
- Complete interactive report
- Embedded visualizations
- Security alerts
- Statistics tables

## Common Use Cases

### 1. Network Troubleshooting

```bash
# Monitor network performance
sudo python packet_sniffer.py -i eth0 --live --stats --dashboard

# Analyze connection issues
python packet_sniffer.py -f problem.pcap --analyze --reconstruct
```

### 2. Security Investigation

```bash
# Investigate suspicious activity
python packet_sniffer.py -f incident.pcap \
  --analyze \
  --detect-threats \
  --detect-exfiltration \
  --geoip \
  --visualize \
  --html-report

# Monitor for intrusions
sudo python packet_sniffer.py -i eth0 \
  --live \
  --detect-threats \
  --detect-exfiltration \
  -v
```

### 3. Protocol Analysis

```bash
# Analyze HTTP traffic
python packet_sniffer.py -f web_traffic.pcap \
  --analyze \
  --filter "tcp port 80" \
  --export

# Analyze DNS queries
python packet_sniffer.py -f dns_traffic.pcap \
  --analyze \
  --filter "udp port 53" \
  --detect-threats
```

### 4. Bandwidth Monitoring

```bash
# Monitor bandwidth usage
sudo python packet_sniffer.py -i eth0 \
  --live \
  --stats \
  --dashboard \
  -t 3600  # 1 hour
```

### 5. Forensics Analysis

```bash
# Complete forensic analysis
python packet_sniffer.py -f evidence.pcap \
  --analyze \
  --detect-threats \
  --detect-exfiltration \
  --reconstruct \
  --geoip \
  --visualize \
  --html-report \
  --export \
  -o forensics_output/
```

## Configuration File

Create a `config.yaml` file:

```yaml
capture:
  interface: eth0
  promisc: true
  timeout: 1
  buffer_size: 65536

analysis:
  enabled_protocols:
    - http
    - https
    - dns
    - ftp
    - ssh
  deep_inspection: true

detection:
  suspicious_patterns: true
  data_exfiltration: true
  port_scan_threshold: 20
  connection_threshold: 100

geoip:
  enabled: true
  database_path: data/GeoLite2-City.mmdb

export:
  formats:
    - json
    - csv
  output_dir: output
```

Use with:
```bash
python packet_sniffer.py -f capture.pcap --config config.yaml --analyze
```

## Troubleshooting

### Permission Denied

**Problem**: Cannot capture packets

**Solution**: Run with sudo/root privileges
```bash
sudo python packet_sniffer.py -i eth0 --live
```

### Interface Not Found

**Problem**: Network interface doesn't exist

**Solution**: List available interfaces
```bash
# Linux
ip link show

# macOS
ifconfig

# Windows
ipconfig
```

### No Packets Captured

**Problem**: Filter too restrictive

**Solution**: Broaden filter or remove it
```bash
# Remove filter
sudo python packet_sniffer.py -i eth0 --live

# Use broader filter
sudo python packet_sniffer.py -i eth0 --live --filter "tcp"
```

### Import Errors

**Problem**: Missing dependencies

**Solution**: Install requirements
```bash
pip install -r requirements.txt
```

### GeoIP Not Working

**Problem**: Database not found

**Solution**: Download GeoIP database
```bash
python src/utils/setup_geoip.py
# Follow instructions to download database
```

### High CPU Usage

**Problem**: Too much processing

**Solutions**:
- Use BPF filters to reduce packet volume
- Disable unnecessary features (--geoip, --reconstruct)
- Analyze PCAP files offline instead of live capture

## Best Practices

1. **Use Filters**: Always use BPF filters to capture only relevant traffic
2. **Limit Scope**: Capture for specific time periods or packet counts
3. **Save PCAPs**: Save captures for later analysis
4. **Regular Monitoring**: Schedule periodic captures for baseline establishment
5. **Secure Storage**: Encrypt and secure packet captures (may contain sensitive data)
6. **Legal Compliance**: Only capture traffic you're authorized to monitor

## Advanced Tips

### Capture Rotation

```bash
# Capture to multiple files
tcpdump -i eth0 -w capture_%Y%m%d_%H%M%S.pcap -G 3600 -W 24
```

### Remote Capture

```bash
# Capture on remote host
ssh user@remotehost 'sudo tcpdump -i eth0 -w -' > remote_capture.pcap
```

### Continuous Monitoring

```bash
# Run as systemd service or cron job
*/5 * * * * /usr/bin/python3 /path/to/packet_sniffer.py -i eth0 -c 1000 --export
```

## Getting Help

- Read the documentation in `docs/`
- Check example scripts in `examples/`
- Review educational materials in `docs/educational/`
- Report issues on GitHub

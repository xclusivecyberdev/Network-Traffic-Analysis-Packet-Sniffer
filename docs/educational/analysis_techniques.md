# Network Traffic Analysis Techniques

## Introduction

Network traffic analysis is the process of intercepting, recording, and analyzing network communication to understand network behavior, troubleshoot issues, and detect security threats.

## Analysis Methodologies

### 1. Real-Time Analysis

**Purpose**: Monitor network activity as it happens

**Use Cases**:
- Intrusion detection
- Performance monitoring
- Troubleshooting active issues
- Bandwidth management

**Techniques**:
```python
# Example: Real-time packet capture with callback
capture.add_callback(process_packet)
capture.start_capture()
```

**Advantages**:
- Immediate threat detection
- Live performance metrics
- Quick response to issues

**Challenges**:
- High resource usage
- Potential packet loss
- Requires continuous monitoring

### 2. Forensic Analysis

**Purpose**: Investigate past network events

**Use Cases**:
- Security incident investigation
- Compliance auditing
- Post-mortem analysis
- Evidence collection

**Techniques**:
```python
# Example: Analyze saved PCAP file
packets = capture.load_pcap('evidence.pcap')
for packet in packets:
    analyze(packet)
```

**Advantages**:
- Complete data available
- Time for thorough analysis
- Repeatable examination

**Challenges**:
- Storage requirements
- Data retention policies
- Delayed threat detection

### 3. Statistical Analysis

**Purpose**: Identify patterns and trends in network traffic

**Key Metrics**:

**Volume Metrics**:
- Total packets/bytes
- Packets per second
- Bytes per second
- Protocol distribution

**Connection Metrics**:
- Active connections
- Connection duration
- Connection rate
- Failed connections

**Performance Metrics**:
- Latency
- Packet loss
- Retransmissions
- Throughput

**Example Analysis**:
```python
stats = statistics.get_summary()
print(f"Average packet size: {stats['average_packet_size']}")
print(f"Bandwidth usage: {stats['bytes_per_second']} bytes/s")
```

## Protocol-Specific Analysis

### HTTP/HTTPS Analysis

**What to Look For**:
- Request methods distribution
- Status code patterns
- User-Agent strings
- URL patterns
- Content types
- Response times

**Security Indicators**:
```python
# Suspicious patterns
- SQL injection attempts in URLs
- XSS attempts in parameters
- Directory traversal (../)
- Scanner user-agents (sqlmap, nikto)
- Unusual status codes (401, 403 spikes)
- Large POST requests
```

**Performance Analysis**:
- Response time distribution
- Cache hit/miss ratio
- Compression usage
- Keep-alive connections

### DNS Analysis

**Normal Behavior**:
- Regular domain lookups
- Reasonable TTL values
- Standard query types (A, AAAA, MX)
- Low query rate per domain

**Suspicious Indicators**:
```python
# Red flags
- Very long domain names (>50 chars)
- High entropy subdomains
- Unusual query types (TXT, NULL)
- High query frequency
- Failed queries to random domains
- Queries to newly registered domains
```

**Analysis Techniques**:
```python
# Example: Analyze DNS queries
dns_analyzer = DNSAnalyzer()
suspicious = dns_analyzer.get_suspicious_queries()
tunneling = dns_analyzer.get_tunneling_suspects()
```

### TCP Connection Analysis

**Connection States**:
1. **CLOSED**: No connection
2. **LISTEN**: Waiting for connection
3. **SYN-SENT**: Initiated connection
4. **SYN-RECEIVED**: Received connection request
5. **ESTABLISHED**: Active connection
6. **FIN-WAIT**: Closing connection
7. **CLOSE-WAIT**: Waiting to close
8. **TIME-WAIT**: Waiting before full close

**Connection Metrics**:
```python
# Flow analysis
flow_data = flow_analyzer.get_active_flows()
for flow in flow_data:
    print(f"Duration: {flow['duration']}s")
    print(f"Bytes: {flow['bytes']}")
    print(f"Packets: {flow['packets']}")
```

**Abnormal Patterns**:
- Half-open connections (SYN without SYN-ACK)
- Excessive retransmissions
- RST storms
- Very short connections
- Very long idle connections

## Threat Detection Techniques

### 1. Signature-Based Detection

**Concept**: Match traffic against known attack patterns

**Examples**:
```python
# SQL injection signatures
patterns = [
    r"union.*select",
    r"1=1",
    r"' or '1'='1",
    r"exec\s*\(",
]

# Scan for patterns
for packet in http_packets:
    for pattern in patterns:
        if re.search(pattern, packet.payload, re.I):
            alert("SQL injection detected")
```

**Advantages**:
- High accuracy for known attacks
- Low false positive rate
- Fast detection

**Limitations**:
- Cannot detect new attacks
- Easy to evade with obfuscation
- Requires constant updates

### 2. Anomaly-Based Detection

**Concept**: Detect deviations from normal behavior

**Baseline Establishment**:
```python
# Normal traffic profile
baseline = {
    'avg_packet_rate': 1000,
    'typical_protocols': ['TCP', 'UDP', 'ICMP'],
    'common_ports': [80, 443, 22, 53],
    'normal_connections': 100,
}

# Detect anomalies
if current_rate > baseline['avg_packet_rate'] * 2:
    alert("Unusual traffic spike")
```

**Advantages**:
- Can detect zero-day attacks
- Adaptive to environment
- Harder to evade

**Limitations**:
- Higher false positive rate
- Requires training period
- Sensitive to network changes

### 3. Behavioral Analysis

**Concept**: Analyze patterns over time

**Beaconing Detection**:
```python
# Regular C2 communication
def detect_beaconing(connections):
    for conn in connections:
        if conn['packet_count'] > 100:
            intervals = calculate_intervals(conn)
            if is_regular(intervals):
                alert(f"Beaconing detected: {conn['dst_ip']}")
```

**Data Exfiltration Detection**:
```python
# Large outbound transfers
def detect_exfiltration(flows):
    for flow in flows:
        if flow['bytes_sent'] > threshold:
            if flow['dst_ip'] not in whitelist:
                alert(f"Possible exfiltration to {flow['dst_ip']}")
```

## Advanced Analysis Techniques

### 1. Stream Reconstruction

**Purpose**: Reassemble TCP streams to extract transferred data

**Process**:
```python
# Reconstruct TCP stream
reconstructor = PacketReconstructor()
for packet in packets:
    stream = reconstructor.process_packet(packet)

# Extract data
for stream in reconstructor.get_all_streams():
    if stream.complete:
        data = stream.get_combined_data()
        analyze_data(data)
```

**Applications**:
- File extraction
- Credential harvesting
- Protocol analysis
- Forensic investigation

### 2. Geo-Location Analysis

**Purpose**: Map network connections geographically

**Implementation**:
```python
# Lookup IP locations
geoip = GeoIPLookup('GeoLite2-City.mmdb')
for ip in unique_ips:
    location = geoip.lookup(ip)
    print(f"{ip} -> {location['country']} ({location['city']})")
```

**Security Applications**:
- Detect connections to risky countries
- Identify geographic anomalies
- Track botnet distributions
- Verify expected traffic patterns

### 3. Entropy Analysis

**Purpose**: Detect encrypted or random data

**Concept**: Calculate Shannon entropy to identify randomness

```python
import math

def calculate_entropy(data):
    if not data:
        return 0

    entropy = 0
    for x in range(256):
        p_x = data.count(bytes([x])) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)

    return entropy

# High entropy = encrypted/compressed/random
# Low entropy = plaintext/structured
```

**Applications**:
- Detect encrypted channels
- Identify packed malware
- Find encoded data
- Spot compression usage

### 4. Time Series Analysis

**Purpose**: Analyze traffic patterns over time

**Techniques**:

**Trend Analysis**:
```python
# Detect increasing traffic
bandwidth_history = monitor.get_bandwidth_over_time()
if detect_upward_trend(bandwidth_history):
    alert("Bandwidth usage trending up")
```

**Periodicity Detection**:
```python
# Find repeating patterns
def find_periodicity(timestamps):
    intervals = calculate_intervals(timestamps)
    period = detect_common_interval(intervals)
    return period
```

**Correlation Analysis**:
```python
# Correlate different metrics
correlate(packet_rate, error_rate)
correlate(bandwidth, connection_count)
```

## Visualization Techniques

### 1. Time-Based Visualizations

**Line Charts**:
- Bandwidth over time
- Packet rate over time
- Connection count over time

**Use Cases**:
- Identify traffic spikes
- Detect periodic patterns
- Monitor trends

### 2. Distribution Visualizations

**Pie Charts**:
- Protocol distribution
- Port distribution
- Traffic by country

**Bar Charts**:
- Top talkers
- Most active ports
- Alert distribution

**Histograms**:
- Packet size distribution
- Connection duration
- Response time distribution

### 3. Network Visualizations

**Node Graphs**:
- Connection relationships
- Communication patterns
- Network topology

**Heat Maps**:
- Traffic intensity
- Geographic distribution
- Time-based patterns

## Best Practices

### 1. Filtering and Sampling

**BPF Filters**:
```bash
# Capture only HTTP traffic
tcpdump -i eth0 'tcp port 80'

# Capture specific host
tcpdump -i eth0 'host 192.168.1.10'

# Capture DNS queries
tcpdump -i eth0 'udp port 53'
```

**Sampling Strategy**:
- Full capture: Complete visibility (high resource)
- Sampled capture: Reduced storage (may miss events)
- Triggered capture: Capture on specific events

### 2. Data Retention

**Considerations**:
- Storage capacity
- Legal requirements
- Analysis needs
- Privacy concerns

**Strategy**:
```python
# Tiered retention
immediate: 7 days (full packets)
recent: 30 days (metadata only)
archive: 1 year (summaries)
```

### 3. Privacy and Legal Compliance

**Guidelines**:
- Only capture authorized networks
- Follow data protection regulations (GDPR, etc.)
- Secure captured data
- Limit access to sensitive information
- Document capture policies

### 4. Performance Optimization

**Techniques**:
- Use hardware acceleration
- Implement efficient filtering
- Batch processing
- Parallel analysis
- Database indexing for metadata

## Reporting and Documentation

### Analysis Report Structure

1. **Executive Summary**
   - Key findings
   - Risk level
   - Recommendations

2. **Methodology**
   - Capture details
   - Tools used
   - Analysis techniques

3. **Findings**
   - Statistics
   - Anomalies
   - Security issues

4. **Evidence**
   - Packet captures
   - Screenshots
   - Visualizations

5. **Recommendations**
   - Immediate actions
   - Long-term improvements
   - Monitoring suggestions

### Visualization Best Practices

- Use appropriate chart types
- Include clear labels and legends
- Highlight important findings
- Maintain consistent styling
- Provide context for data

## Common Pitfalls

1. **Analysis Bias**: Don't assume malicious intent
2. **Incomplete Data**: Consider capture limitations
3. **False Positives**: Verify alerts before acting
4. **Tunnel Vision**: Look at broader context
5. **Ignoring Encryption**: Encrypted ≠ malicious

## Tools and Resources

### Complementary Tools
- Wireshark: GUI packet analyzer
- tcpdump: Command-line capture
- Zeek: Network security monitor
- Suricata: IDS/IPS
- Moloch: Packet indexing

### Learning Resources
- Wireshark University
- SANS Network Forensics
- Practical Packet Analysis (book)
- TCP/IP Illustrated (book series)

## Conclusion

Effective network traffic analysis combines:
- Technical knowledge of protocols
- Understanding of normal behavior
- Pattern recognition skills
- Security awareness
- Proper tooling

Practice and experience are key to becoming proficient at identifying both legitimate traffic patterns and security threats.

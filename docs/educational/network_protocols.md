# Network Protocols - Educational Guide

## Introduction to Network Protocols

Network protocols are standardized rules and conventions that enable devices to communicate over a network. This guide covers the fundamental protocols analyzed by this tool.

## OSI Model Reference

The OSI (Open Systems Interconnection) model defines seven layers of network communication:

1. **Physical Layer** - Hardware, cables, signals
2. **Data Link Layer** - MAC addresses, switches
3. **Network Layer** - IP addressing, routing
4. **Transport Layer** - TCP, UDP, port numbers
5. **Session Layer** - Session management
6. **Presentation Layer** - Data formatting, encryption
7. **Application Layer** - HTTP, DNS, FTP, etc.

## Core Protocols

### IP (Internet Protocol)

**Purpose**: Routes packets across networks

**IPv4 Header Fields**:
- **Version**: IP version (4 for IPv4)
- **IHL**: Internet Header Length
- **ToS**: Type of Service (QoS marking)
- **Total Length**: Packet size in bytes
- **Identification**: Unique packet ID
- **Flags**: Fragmentation control (DF, MF)
- **TTL**: Time To Live (hop limit)
- **Protocol**: Upper layer protocol (6=TCP, 17=UDP)
- **Source/Destination IP**: Addresses

**Example Analysis**:
```
IP Packet: 192.168.1.10 -> 8.8.8.8
Protocol: TCP (6)
TTL: 64
Length: 1500 bytes
```

### TCP (Transmission Control Protocol)

**Purpose**: Reliable, connection-oriented transport

**Key Features**:
- Connection establishment (3-way handshake)
- Ordered delivery
- Flow control
- Congestion control
- Error detection and recovery

**TCP Flags**:
- **SYN**: Synchronize (connection start)
- **ACK**: Acknowledgment
- **FIN**: Finish (connection end)
- **RST**: Reset connection
- **PSH**: Push data immediately
- **URG**: Urgent data

**Three-Way Handshake**:
```
Client -> Server: SYN
Server -> Client: SYN-ACK
Client -> Server: ACK
```

**Common Ports**:
- 20/21: FTP
- 22: SSH
- 23: Telnet
- 25: SMTP
- 80: HTTP
- 443: HTTPS
- 3306: MySQL
- 5432: PostgreSQL

### UDP (User Datagram Protocol)

**Purpose**: Fast, connectionless transport

**Characteristics**:
- No connection establishment
- No delivery guarantee
- Lower overhead than TCP
- Used for real-time applications

**Common Ports**:
- 53: DNS
- 67/68: DHCP
- 123: NTP
- 161/162: SNMP
- 514: Syslog

### ICMP (Internet Control Message Protocol)

**Purpose**: Network diagnostics and error reporting

**Common ICMP Types**:
- **Type 0**: Echo Reply (ping response)
- **Type 3**: Destination Unreachable
- **Type 8**: Echo Request (ping)
- **Type 11**: Time Exceeded (traceroute)

## Application Layer Protocols

### HTTP (Hypertext Transfer Protocol)

**Purpose**: Web communication

**Request Methods**:
- **GET**: Retrieve resource
- **POST**: Submit data
- **PUT**: Update resource
- **DELETE**: Remove resource
- **HEAD**: Get headers only
- **OPTIONS**: Query supported methods

**Status Codes**:
- **1xx**: Informational
- **2xx**: Success (200 OK, 201 Created)
- **3xx**: Redirection (301 Moved, 302 Found)
- **4xx**: Client Error (400 Bad Request, 404 Not Found)
- **5xx**: Server Error (500 Internal Error, 503 Unavailable)

**Example HTTP Request**:
```
GET /index.html HTTP/1.1
Host: www.example.com
User-Agent: Mozilla/5.0
Accept: text/html
```

**Example HTTP Response**:
```
HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 1234
Server: Apache/2.4

<html>...</html>
```

### HTTPS (HTTP Secure)

**Purpose**: Encrypted web communication

**Key Concepts**:
- Uses TLS/SSL for encryption
- Port 443 (default)
- Certificate-based authentication
- End-to-end encryption

**TLS Handshake**:
1. Client Hello (supported ciphers)
2. Server Hello (chosen cipher)
3. Certificate exchange
4. Key exchange
5. Encrypted communication begins

**Note**: HTTPS traffic is encrypted, so payload inspection requires decryption keys or MitM positioning.

### DNS (Domain Name System)

**Purpose**: Resolve domain names to IP addresses

**Query Types**:
- **A**: IPv4 address
- **AAAA**: IPv6 address
- **CNAME**: Canonical name (alias)
- **MX**: Mail server
- **NS**: Name server
- **PTR**: Reverse lookup
- **TXT**: Text records
- **SOA**: Start of authority

**DNS Query Example**:
```
Query: www.example.com
Type: A (IPv4)
Class: IN (Internet)
```

**DNS Response Example**:
```
Answer: www.example.com -> 93.184.216.34
TTL: 3600 seconds
Type: A
```

**Security Considerations**:
- DNS spoofing/cache poisoning
- DNS tunneling (data exfiltration)
- DGA (Domain Generation Algorithms)

### FTP (File Transfer Protocol)

**Purpose**: File transfer between systems

**Characteristics**:
- Uses two channels:
  - **Control**: Port 21 (commands)
  - **Data**: Port 20 or dynamic (file transfer)
- Credentials sent in plaintext (security risk)
- Active vs. Passive modes

**Common Commands**:
- USER: Username
- PASS: Password
- LIST: Directory listing
- RETR: Download file
- STOR: Upload file
- PWD: Print working directory
- CWD: Change directory
- QUIT: Disconnect

**Security Note**: FTP transmits credentials in cleartext. Use SFTP or FTPS for secure transfers.

### SSH (Secure Shell)

**Purpose**: Secure remote access

**Features**:
- Encrypted communication
- Strong authentication
- Port forwarding
- File transfer (SCP, SFTP)

**Version Detection**:
```
SSH-2.0-OpenSSH_8.2p1 Ubuntu-4
```

## Protocol Analysis Techniques

### Deep Packet Inspection (DPI)

Examining packet contents beyond headers to understand application behavior.

**Levels of Inspection**:
1. **Header Analysis**: IP, TCP, UDP headers
2. **Protocol Identification**: Detect application protocol
3. **Content Inspection**: Analyze payload data
4. **Pattern Matching**: Look for signatures

### Traffic Pattern Analysis

**Metrics to Monitor**:
- Packet rate (packets/second)
- Bandwidth usage (bytes/second)
- Protocol distribution
- Connection patterns
- Temporal patterns

### Flow Analysis

**5-Tuple Flow Identification**:
- Source IP
- Destination IP
- Source Port
- Destination Port
- Protocol

**Flow Metrics**:
- Duration
- Bytes transferred
- Packet count
- Inter-arrival times

## Security Analysis

### Attack Patterns

**Port Scanning**:
- SYN scan: Send SYN, check for SYN-ACK
- FIN scan: Send FIN to closed ports
- Xmas scan: FIN, PSH, URG flags set
- Detection: Many connections to different ports

**DoS/DDoS**:
- SYN flood: Many SYN packets, no ACK
- ICMP flood: Excessive ping traffic
- UDP flood: High-volume UDP packets
- Detection: Abnormal packet rates

**Data Exfiltration**:
- Large outbound transfers
- DNS tunneling (long subdomains)
- Unusual protocol usage
- Beaconing (regular intervals)

### Anomaly Detection

**Baseline Establishment**:
1. Normal traffic patterns
2. Typical protocol usage
3. Standard connection behavior
4. Regular bandwidth levels

**Anomaly Indicators**:
- Unusual ports
- Abnormal packet sizes
- Geographic anomalies
- Time-based irregularities
- Protocol violations

## Practical Examples

### Identifying HTTP vs HTTPS Traffic

**HTTP Traffic**:
- Port 80
- Cleartext payload
- Readable methods (GET, POST)
- Visible URLs and headers

**HTTPS Traffic**:
- Port 443
- Encrypted payload
- TLS handshake visible
- Cannot read content without decryption

### Detecting Malicious DNS Queries

**Indicators**:
- Excessively long domain names
- Random-looking strings
- High query frequency
- Unusual TLDs (.tk, .ml, .ga)
- Base64/hex patterns in subdomains

### Analyzing TCP Connections

**Normal Connection**:
```
SYN ->
<- SYN-ACK
ACK ->
[Data exchange]
FIN ->
<- FIN-ACK
ACK ->
```

**Connection Refused**:
```
SYN ->
<- RST-ACK
```

**Connection Timeout**:
```
SYN ->
[retransmissions]
[no response]
```

## Best Practices

1. **Understand Context**: Know what's normal for your network
2. **Correlate Events**: Look for patterns across multiple indicators
3. **Verify Findings**: Cross-reference with other data sources
4. **Document Baselines**: Maintain records of normal behavior
5. **Stay Updated**: Keep current with new protocols and threats

## Further Reading

- RFC 791: Internet Protocol
- RFC 793: Transmission Control Protocol
- RFC 2616: HTTP/1.1
- RFC 1035: Domain Names
- RFC 959: File Transfer Protocol
- OWASP Top 10: Web application security risks
- MITRE ATT&CK: Adversary tactics and techniques

## Glossary

- **Packet**: Unit of data transmitted over a network
- **Frame**: Data link layer packet (includes MAC addresses)
- **Segment**: Transport layer data unit (TCP)
- **Datagram**: Network layer packet (IP) or UDP data unit
- **MTU**: Maximum Transmission Unit (typically 1500 bytes)
- **Fragmentation**: Splitting packets to fit MTU
- **TTL**: Time To Live (hop limit for packets)
- **Port**: Logical endpoint for network connections
- **Socket**: IP address + port combination
- **Handshake**: Connection establishment process
- **ACK**: Acknowledgment of received data
- **Checksum**: Error detection value

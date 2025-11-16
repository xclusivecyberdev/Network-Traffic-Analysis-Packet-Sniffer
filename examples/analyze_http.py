#!/usr/bin/env python3
"""
HTTP traffic analysis example.
Demonstrates HTTP protocol analysis and URL extraction.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.packet_capture import PacketCapture
from protocols.http_analyzer import HTTPAnalyzer


def main():
    # Create HTTP analyzer
    http_analyzer = HTTPAnalyzer()

    # Load PCAP file (replace with your file)
    capture = PacketCapture()

    print("Loading PCAP file...")
    try:
        packets = capture.load_pcap('traffic.pcap')
    except FileNotFoundError:
        print("Error: traffic.pcap not found")
        print("Please provide a PCAP file with HTTP traffic")
        return

    print(f"Loaded {len(packets)} packets\n")

    # Analyze each packet
    print("Analyzing HTTP traffic...")
    for packet in packets:
        result = http_analyzer.analyze_packet(packet)
        if result:
            if result['type'] == 'request':
                print(f"\nHTTP Request:")
                print(f"  Method: {result['method']}")
                print(f"  URL: {result['full_url']}")
                print(f"  User-Agent: {result['user_agent']}")
            elif result['type'] == 'response':
                print(f"\nHTTP Response:")
                print(f"  Status: {result['status_code']} {result['status_message']}")
                print(f"  Content-Type: {result['content_type']}")
                print(f"  Server: {result['server']}")

    # Display statistics
    print("\n" + "="*60)
    print("HTTP Statistics:")
    print("="*60)

    stats = http_analyzer.get_statistics()
    print(f"\nTotal Requests: {stats['total_requests']}")
    print(f"Total Responses: {stats['total_responses']}")
    print(f"Unique URLs: {stats['unique_urls']}")

    print("\nMethod Distribution:")
    for method, count in stats['method_distribution'].items():
        print(f"  {method}: {count}")

    print("\nStatus Code Distribution:")
    for status, count in stats['status_distribution'].items():
        print(f"  {status}: {count}")

    # Show extracted URLs
    print(f"\nExtracted URLs ({len(http_analyzer.get_urls())} total):")
    for url in http_analyzer.get_urls()[:10]:  # Show first 10
        print(f"  {url}")

    # Check for suspicious requests
    suspicious = http_analyzer.get_suspicious_requests()
    if suspicious:
        print(f"\n⚠️  WARNING: {len(suspicious)} suspicious requests detected!")
        for req in suspicious[:5]:
            print(f"  - {req['method']} {req['uri']}")


if __name__ == '__main__':
    main()

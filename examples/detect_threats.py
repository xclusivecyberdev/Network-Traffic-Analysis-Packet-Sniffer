#!/usr/bin/env python3
"""
Threat detection example.
Demonstrates security analysis and anomaly detection.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.packet_capture import PacketCapture
from detection.anomaly_detector import AnomalyDetector
from detection.exfiltration_detector import ExfiltrationDetector


def main():
    # Create detectors
    anomaly_detector = AnomalyDetector()
    exfil_detector = ExfiltrationDetector()

    # Load PCAP file
    capture = PacketCapture()

    print("Loading PCAP file for threat analysis...")
    try:
        packets = capture.load_pcap('traffic.pcap')
    except FileNotFoundError:
        print("Error: traffic.pcap not found")
        return

    print(f"Loaded {len(packets)} packets\n")

    # Analyze packets
    print("Analyzing for security threats...")
    anomaly_count = 0
    exfil_count = 0

    for i, packet in enumerate(packets):
        # Anomaly detection
        anomalies = anomaly_detector.analyze_packet(packet)
        if anomalies:
            anomaly_count += len(anomalies)
            for anomaly in anomalies:
                print(f"\n🚨 ANOMALY DETECTED:")
                print(f"   Type: {anomaly['type']}")
                print(f"   Severity: {anomaly['severity'].upper()}")
                print(f"   {anomaly['description']}")

        # Exfiltration detection
        exfil_alerts = exfil_detector.analyze_packet(packet)
        if exfil_alerts:
            exfil_count += len(exfil_alerts)
            for alert in exfil_alerts:
                print(f"\n🔴 EXFILTRATION ALERT:")
                print(f"   Type: {alert['type']}")
                print(f"   Severity: {alert['severity'].upper()}")
                print(f"   {alert['description']}")

        # Progress indicator
        if (i + 1) % 1000 == 0:
            print(f"Processed {i + 1} packets...")

    # Summary
    print("\n" + "="*60)
    print("THREAT ANALYSIS SUMMARY")
    print("="*60)

    # Anomaly summary
    anomaly_summary = anomaly_detector.get_alert_summary()
    print(f"\nTotal Anomalies Detected: {anomaly_summary['total_alerts']}")
    print(f"  Critical: {anomaly_summary['critical_count']}")
    print(f"  High: {anomaly_summary['high_count']}")
    print(f"  Medium: {anomaly_summary['medium_count']}")

    if anomaly_summary['by_type']:
        print("\nAnomaly Types:")
        for atype, count in anomaly_summary['by_type'].items():
            print(f"  {atype}: {count}")

    # Exfiltration summary
    exfil_summary = exfil_detector.get_summary()
    print(f"\nExfiltration Alerts: {exfil_summary['total_alerts']}")
    print(f"  Large Transfers: {exfil_summary['large_transfers']}")
    print(f"  DNS Tunneling Suspects: {exfil_summary['dns_tunneling_suspects']}")

    # High volume transfers
    high_volume = exfil_detector.get_high_volume_transfers(min_bytes=1024*1024)  # 1MB
    if high_volume:
        print(f"\nHigh Volume Transfers (>1MB):")
        for transfer in high_volume[:5]:
            print(f"  {transfer['src_ip']} -> {transfer['dst_ip']}: "
                  f"{transfer['bytes_sent'] / 1024 / 1024:.2f} MB")

    print("\nAnalysis complete!")


if __name__ == '__main__':
    main()

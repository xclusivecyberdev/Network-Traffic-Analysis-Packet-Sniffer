"""
Packet processor for analyzing and extracting information from packets.
"""

from scapy.all import Packet, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw
from typing import Dict, Any, Optional, List
from datetime import datetime
from collections import defaultdict
import hashlib


class PacketProcessor:
    """
    Processes packets and extracts relevant information.
    """

    def __init__(self):
        """Initialize packet processor."""
        self.sessions = defaultdict(list)
        self.flows = defaultdict(dict)
        self.extracted_data = []

    def process_packet(self, packet: Packet) -> Dict[str, Any]:
        """
        Process a packet and extract information.

        Args:
            packet: Scapy packet to process

        Returns:
            Dictionary containing packet information
        """
        packet_info = {
            'timestamp': datetime.now().isoformat(),
            'length': len(packet),
            'layers': self._get_layers(packet),
            'summary': packet.summary(),
        }

        # Extract network layer info
        if packet.haslayer(IP):
            packet_info['ip'] = self._extract_ip_info(packet[IP])
        elif packet.haslayer(IPv6):
            packet_info['ipv6'] = self._extract_ipv6_info(packet[IPv6])

        # Extract transport layer info
        if packet.haslayer(TCP):
            packet_info['tcp'] = self._extract_tcp_info(packet[TCP])
        elif packet.haslayer(UDP):
            packet_info['udp'] = self._extract_udp_info(packet[UDP])
        elif packet.haslayer(ICMP):
            packet_info['icmp'] = self._extract_icmp_info(packet[ICMP])

        # Extract application layer info
        if packet.haslayer(DNS):
            packet_info['dns'] = self._extract_dns_info(packet[DNS])

        # Extract ARP info
        if packet.haslayer(ARP):
            packet_info['arp'] = self._extract_arp_info(packet[ARP])

        # Extract payload
        if packet.haslayer(Raw):
            packet_info['payload'] = self._extract_payload(packet[Raw])

        # Track session
        session_key = self._get_session_key(packet)
        if session_key:
            self.sessions[session_key].append(packet_info)
            packet_info['session_id'] = session_key

        return packet_info

    @staticmethod
    def _get_layers(packet: Packet) -> List[str]:
        """Extract layer names from packet."""
        layers = []
        counter = 0
        while True:
            layer = packet.getlayer(counter)
            if layer is None:
                break
            layers.append(layer.name)
            counter += 1
        return layers

    @staticmethod
    def _extract_ip_info(ip_layer: IP) -> Dict[str, Any]:
        """Extract IPv4 information."""
        return {
            'version': ip_layer.version,
            'ihl': ip_layer.ihl,
            'tos': ip_layer.tos,
            'len': ip_layer.len,
            'id': ip_layer.id,
            'flags': str(ip_layer.flags),
            'frag': ip_layer.frag,
            'ttl': ip_layer.ttl,
            'proto': ip_layer.proto,
            'src': ip_layer.src,
            'dst': ip_layer.dst,
            'checksum': ip_layer.chksum,
        }

    @staticmethod
    def _extract_ipv6_info(ipv6_layer: IPv6) -> Dict[str, Any]:
        """Extract IPv6 information."""
        return {
            'version': ipv6_layer.version,
            'tc': ipv6_layer.tc,
            'fl': ipv6_layer.fl,
            'plen': ipv6_layer.plen,
            'nh': ipv6_layer.nh,
            'hlim': ipv6_layer.hlim,
            'src': ipv6_layer.src,
            'dst': ipv6_layer.dst,
        }

    @staticmethod
    def _extract_tcp_info(tcp_layer: TCP) -> Dict[str, Any]:
        """Extract TCP information."""
        return {
            'sport': tcp_layer.sport,
            'dport': tcp_layer.dport,
            'seq': tcp_layer.seq,
            'ack': tcp_layer.ack,
            'dataofs': tcp_layer.dataofs,
            'reserved': tcp_layer.reserved,
            'flags': str(tcp_layer.flags),
            'window': tcp_layer.window,
            'chksum': tcp_layer.chksum,
            'urgptr': tcp_layer.urgptr,
        }

    @staticmethod
    def _extract_udp_info(udp_layer: UDP) -> Dict[str, Any]:
        """Extract UDP information."""
        return {
            'sport': udp_layer.sport,
            'dport': udp_layer.dport,
            'len': udp_layer.len,
            'chksum': udp_layer.chksum,
        }

    @staticmethod
    def _extract_icmp_info(icmp_layer: ICMP) -> Dict[str, Any]:
        """Extract ICMP information."""
        return {
            'type': icmp_layer.type,
            'code': icmp_layer.code,
            'chksum': icmp_layer.chksum,
            'id': icmp_layer.id if hasattr(icmp_layer, 'id') else None,
            'seq': icmp_layer.seq if hasattr(icmp_layer, 'seq') else None,
        }

    @staticmethod
    def _extract_dns_info(dns_layer: DNS) -> Dict[str, Any]:
        """Extract DNS information."""
        queries = []
        answers = []

        if dns_layer.qd:
            query = dns_layer.qd
            queries.append({
                'qname': query.qname.decode() if query.qname else '',
                'qtype': query.qtype,
                'qclass': query.qclass,
            })

        if dns_layer.an:
            answer_count = dns_layer.ancount
            for i in range(answer_count):
                answer = dns_layer.an[i] if answer_count > 1 else dns_layer.an
                answers.append({
                    'rrname': answer.rrname.decode() if hasattr(answer, 'rrname') and answer.rrname else '',
                    'type': answer.type if hasattr(answer, 'type') else None,
                    'rdata': str(answer.rdata) if hasattr(answer, 'rdata') else '',
                    'ttl': answer.ttl if hasattr(answer, 'ttl') else None,
                })
                if answer_count == 1:
                    break

        return {
            'id': dns_layer.id,
            'qr': dns_layer.qr,
            'opcode': dns_layer.opcode,
            'aa': dns_layer.aa,
            'tc': dns_layer.tc,
            'rd': dns_layer.rd,
            'ra': dns_layer.ra,
            'rcode': dns_layer.rcode,
            'qdcount': dns_layer.qdcount,
            'ancount': dns_layer.ancount,
            'nscount': dns_layer.nscount,
            'arcount': dns_layer.arcount,
            'queries': queries,
            'answers': answers,
        }

    @staticmethod
    def _extract_arp_info(arp_layer: ARP) -> Dict[str, Any]:
        """Extract ARP information."""
        return {
            'hwtype': arp_layer.hwtype,
            'ptype': arp_layer.ptype,
            'hwlen': arp_layer.hwlen,
            'plen': arp_layer.plen,
            'op': arp_layer.op,
            'hwsrc': arp_layer.hwsrc,
            'psrc': arp_layer.psrc,
            'hwdst': arp_layer.hwdst,
            'pdst': arp_layer.pdst,
        }

    @staticmethod
    def _extract_payload(raw_layer: Raw) -> Dict[str, Any]:
        """Extract payload information."""
        payload = bytes(raw_layer.load)
        return {
            'size': len(payload),
            'hash': hashlib.md5(payload).hexdigest(),
            'printable': ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[:100]),
            'hex': payload[:100].hex(),
        }

    def _get_session_key(self, packet: Packet) -> Optional[str]:
        """Generate session key for packet."""
        if packet.haslayer(IP) and packet.haslayer(TCP):
            ip_layer = packet[IP]
            tcp_layer = packet[TCP]

            # Create bidirectional session key
            addr_pair = tuple(sorted([
                (ip_layer.src, tcp_layer.sport),
                (ip_layer.dst, tcp_layer.dport)
            ]))
            return f"{addr_pair[0][0]}:{addr_pair[0][1]}-{addr_pair[1][0]}:{addr_pair[1][1]}"

        return None

    def get_session_packets(self, session_id: str) -> List[Dict[str, Any]]:
        """Get all packets for a specific session."""
        return self.sessions.get(session_id, [])

    def get_all_sessions(self) -> Dict[str, List[Dict[str, Any]]]:
        """Get all tracked sessions."""
        return dict(self.sessions)

    def get_session_count(self) -> int:
        """Get number of tracked sessions."""
        return len(self.sessions)

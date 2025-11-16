"""
DNS protocol analyzer.
"""

from scapy.all import Packet, DNS, DNSQR, DNSRR, IP
from typing import Dict, Any, Optional, List, Set
from collections import defaultdict
import re


class DNSAnalyzer:
    """
    Analyzes DNS traffic and detects anomalies.
    """

    def __init__(self):
        """Initialize DNS analyzer."""
        self.queries = []
        self.responses = []
        self.domain_frequency = defaultdict(int)
        self.ip_resolutions = defaultdict(set)
        self.suspicious_queries = []
        self.query_types = defaultdict(int)
        self.tunneling_suspects = []

    def analyze_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Analyze packet for DNS traffic.

        Args:
            packet: Scapy packet to analyze

        Returns:
            Dictionary with DNS information or None
        """
        if not packet.haslayer(DNS):
            return None

        dns_layer = packet[DNS]
        dns_info = {
            'id': dns_layer.id,
            'is_query': dns_layer.qr == 0,
            'opcode': dns_layer.opcode,
            'flags': {
                'aa': dns_layer.aa,  # Authoritative answer
                'tc': dns_layer.tc,  # Truncated
                'rd': dns_layer.rd,  # Recursion desired
                'ra': dns_layer.ra,  # Recursion available
            },
            'rcode': dns_layer.rcode,
            'question_count': dns_layer.qdcount,
            'answer_count': dns_layer.ancount,
            'authority_count': dns_layer.nscount,
            'additional_count': dns_layer.arcount,
        }

        if packet.haslayer(IP):
            dns_info['src_ip'] = packet[IP].src
            dns_info['dst_ip'] = packet[IP].dst

        # Parse queries
        if dns_layer.qd:
            dns_info['queries'] = self._parse_queries(dns_layer)

        # Parse answers
        if dns_layer.an:
            dns_info['answers'] = self._parse_answers(dns_layer)

        # Track statistics
        if dns_info['is_query']:
            self.queries.append(dns_info)
            if dns_info.get('queries'):
                for query in dns_info['queries']:
                    domain = query['qname']
                    self.domain_frequency[domain] += 1
                    self.query_types[query['qtype_name']] += 1

                    # Check for suspicious patterns
                    if self._is_suspicious_query(query):
                        self.suspicious_queries.append(dns_info)

                    # Check for DNS tunneling
                    if self._check_dns_tunneling(query):
                        self.tunneling_suspects.append(dns_info)
        else:
            self.responses.append(dns_info)
            if dns_info.get('answers'):
                for answer in dns_info['answers']:
                    if 'qname' in answer and 'rdata' in answer:
                        self.ip_resolutions[answer['qname']].add(answer['rdata'])

        return dns_info

    def _parse_queries(self, dns_layer: DNS) -> List[Dict[str, Any]]:
        """Parse DNS queries."""
        queries = []

        if dns_layer.qd:
            query = dns_layer.qd
            queries.append({
                'qname': query.qname.decode() if isinstance(query.qname, bytes) else str(query.qname),
                'qtype': query.qtype,
                'qtype_name': self._get_qtype_name(query.qtype),
                'qclass': query.qclass,
            })

        return queries

    def _parse_answers(self, dns_layer: DNS) -> List[Dict[str, Any]]:
        """Parse DNS answers."""
        answers = []

        if dns_layer.an:
            answer_count = dns_layer.ancount
            for i in range(answer_count):
                try:
                    answer = dns_layer.an[i] if answer_count > 1 else dns_layer.an

                    answer_data = {
                        'rrname': answer.rrname.decode() if isinstance(answer.rrname, bytes) else str(answer.rrname),
                        'type': answer.type,
                        'type_name': self._get_qtype_name(answer.type),
                        'rclass': answer.rclass,
                        'ttl': answer.ttl,
                        'rdlen': answer.rdlen,
                    }

                    # Extract rdata based on type
                    if hasattr(answer, 'rdata'):
                        if answer.type == 1:  # A record
                            answer_data['rdata'] = str(answer.rdata)
                        elif answer.type == 28:  # AAAA record
                            answer_data['rdata'] = str(answer.rdata)
                        elif answer.type == 5:  # CNAME record
                            answer_data['rdata'] = answer.rdata.decode() if isinstance(answer.rdata, bytes) else str(answer.rdata)
                        elif answer.type == 15:  # MX record
                            answer_data['rdata'] = str(answer.rdata)
                        elif answer.type == 2:  # NS record
                            answer_data['rdata'] = answer.rdata.decode() if isinstance(answer.rdata, bytes) else str(answer.rdata)
                        elif answer.type == 16:  # TXT record
                            answer_data['rdata'] = answer.rdata.decode() if isinstance(answer.rdata, bytes) else str(answer.rdata)
                        else:
                            answer_data['rdata'] = str(answer.rdata)

                    # Add to qname for tracking
                    if 'rrname' in answer_data and 'rdata' in answer_data:
                        answer_data['qname'] = answer_data['rrname']

                    answers.append(answer_data)

                    if answer_count == 1:
                        break
                except Exception as e:
                    continue

        return answers

    @staticmethod
    def _get_qtype_name(qtype: int) -> str:
        """Convert query type number to name."""
        types = {
            1: 'A',
            2: 'NS',
            5: 'CNAME',
            6: 'SOA',
            12: 'PTR',
            15: 'MX',
            16: 'TXT',
            28: 'AAAA',
            33: 'SRV',
            255: 'ANY',
        }
        return types.get(qtype, f'TYPE{qtype}')

    def _is_suspicious_query(self, query: Dict[str, Any]) -> bool:
        """Detect suspicious DNS queries."""
        domain = query['qname'].lower()

        # Check for DGA (Domain Generation Algorithm) patterns
        if self._check_dga(domain):
            return True

        # Check for suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz']
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            return True

        # Check for excessive subdomain levels
        if domain.count('.') > 5:
            return True

        # Check for long random-looking subdomains
        parts = domain.split('.')
        for part in parts:
            if len(part) > 20:
                # Check for randomness (high consonant-vowel ratio)
                consonants = sum(1 for c in part if c in 'bcdfghjklmnpqrstvwxyz')
                if len(part) > 0 and consonants / len(part) > 0.7:
                    return True

        return False

    def _check_dga(self, domain: str) -> bool:
        """Check for Domain Generation Algorithm patterns."""
        parts = domain.split('.')
        if len(parts) < 2:
            return False

        # Check main domain (second-level domain)
        main_domain = parts[-2] if len(parts) >= 2 else parts[0]

        # DGA domains often have:
        # 1. Long length (> 12 characters)
        # 2. High entropy
        # 3. Few vowels
        if len(main_domain) > 12:
            vowels = sum(1 for c in main_domain if c in 'aeiou')
            consonants = sum(1 for c in main_domain if c.isalpha() and c not in 'aeiou')

            if consonants > 0 and vowels / max(consonants, 1) < 0.3:
                return True

        return False

    def _check_dns_tunneling(self, query: Dict[str, Any]) -> bool:
        """Check for potential DNS tunneling."""
        domain = query['qname']

        # DNS tunneling indicators:
        # 1. Very long subdomain names
        # 2. High frequency of queries to same domain
        # 3. Unusual characters or encoding

        parts = domain.split('.')
        for part in parts[:-2]:  # Exclude TLD and main domain
            # Check for long encoded subdomains
            if len(part) > 40:
                return True

            # Check for base64/hex encoding patterns
            if re.match(r'^[A-Za-z0-9+/]{20,}={0,2}$', part):  # Base64
                return True
            if re.match(r'^[A-Fa-f0-9]{32,}$', part):  # Hex
                return True

        # Check query frequency
        if self.domain_frequency.get(domain, 0) > 100:
            return True

        return False

    def get_top_domains(self, limit: int = 10) -> List[tuple]:
        """Get most frequently queried domains."""
        return sorted(self.domain_frequency.items(), key=lambda x: x[1], reverse=True)[:limit]

    def get_domain_resolutions(self, domain: str) -> Set[str]:
        """Get all IP resolutions for a domain."""
        return self.ip_resolutions.get(domain, set())

    def get_suspicious_queries(self) -> List[Dict[str, Any]]:
        """Get suspicious DNS queries."""
        return self.suspicious_queries

    def get_tunneling_suspects(self) -> List[Dict[str, Any]]:
        """Get potential DNS tunneling attempts."""
        return self.tunneling_suspects

    def get_statistics(self) -> Dict[str, Any]:
        """Get DNS traffic statistics."""
        return {
            'total_queries': len(self.queries),
            'total_responses': len(self.responses),
            'unique_domains': len(self.domain_frequency),
            'query_type_distribution': dict(self.query_types),
            'suspicious_queries': len(self.suspicious_queries),
            'tunneling_suspects': len(self.tunneling_suspects),
            'top_domains': self.get_top_domains(10),
        }

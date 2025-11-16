"""
HTTP/HTTPS protocol analyzer.
"""

from scapy.all import Packet, TCP, Raw
from typing import Dict, Any, Optional, List
import re
from urllib.parse import urlparse, parse_qs


class HTTPAnalyzer:
    """
    Analyzes HTTP and HTTPS traffic.
    """

    HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'TRACE', 'CONNECT']
    HTTP_VERSIONS = ['HTTP/1.0', 'HTTP/1.1', 'HTTP/2', 'HTTP/3']

    def __init__(self):
        """Initialize HTTP analyzer."""
        self.sessions = {}
        self.requests = []
        self.responses = []
        self.extracted_urls = []
        self.extracted_headers = []
        self.suspicious_requests = []

    def analyze_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Analyze packet for HTTP traffic.

        Args:
            packet: Scapy packet to analyze

        Returns:
            Dictionary with HTTP information or None
        """
        if not packet.haslayer(TCP) or not packet.haslayer(Raw):
            return None

        tcp_layer = packet[TCP]
        raw_layer = packet[Raw]

        # Common HTTP ports
        if tcp_layer.dport not in [80, 8080, 8000, 8888, 3000] and \
           tcp_layer.sport not in [80, 8080, 8000, 8888, 3000]:
            return None

        try:
            payload = raw_layer.load.decode('utf-8', errors='ignore')
        except:
            return None

        # Check if it's an HTTP request
        http_request = self._parse_http_request(payload)
        if http_request:
            http_request['src_ip'] = packet['IP'].src if packet.haslayer('IP') else None
            http_request['dst_ip'] = packet['IP'].dst if packet.haslayer('IP') else None
            http_request['src_port'] = tcp_layer.sport
            http_request['dst_port'] = tcp_layer.dport
            self.requests.append(http_request)

            # Check for suspicious patterns
            if self._is_suspicious_request(http_request):
                self.suspicious_requests.append(http_request)

            return http_request

        # Check if it's an HTTP response
        http_response = self._parse_http_response(payload)
        if http_response:
            http_response['src_ip'] = packet['IP'].src if packet.haslayer('IP') else None
            http_response['dst_ip'] = packet['IP'].dst if packet.haslayer('IP') else None
            http_response['src_port'] = tcp_layer.sport
            http_response['dst_port'] = tcp_layer.dport
            self.responses.append(http_response)
            return http_response

        return None

    def _parse_http_request(self, payload: str) -> Optional[Dict[str, Any]]:
        """Parse HTTP request."""
        lines = payload.split('\r\n')
        if not lines:
            return None

        # Parse request line
        request_line = lines[0]
        parts = request_line.split(' ')

        if len(parts) < 3:
            return None

        method = parts[0]
        if method not in self.HTTP_METHODS:
            return None

        uri = parts[1]
        version = parts[2] if len(parts) > 2 else 'HTTP/1.0'

        # Parse headers
        headers = {}
        body_start = 1
        for i, line in enumerate(lines[1:], 1):
            if line == '':
                body_start = i + 1
                break
            if ': ' in line:
                key, value = line.split(': ', 1)
                headers[key] = value

        # Extract body
        body = '\r\n'.join(lines[body_start:]) if body_start < len(lines) else ''

        # Parse URL
        host = headers.get('Host', '')
        full_url = f"http://{host}{uri}" if host else uri

        request_info = {
            'type': 'request',
            'method': method,
            'uri': uri,
            'version': version,
            'headers': headers,
            'host': host,
            'full_url': full_url,
            'user_agent': headers.get('User-Agent', ''),
            'referer': headers.get('Referer', ''),
            'content_type': headers.get('Content-Type', ''),
            'content_length': headers.get('Content-Length', '0'),
            'body_preview': body[:200] if body else '',
            'has_body': len(body) > 0,
        }

        # Extract query parameters
        parsed_url = urlparse(full_url)
        if parsed_url.query:
            request_info['query_params'] = parse_qs(parsed_url.query)

        self.extracted_urls.append(full_url)

        return request_info

    def _parse_http_response(self, payload: str) -> Optional[Dict[str, Any]]:
        """Parse HTTP response."""
        lines = payload.split('\r\n')
        if not lines:
            return None

        # Parse status line
        status_line = lines[0]
        if not any(version in status_line for version in self.HTTP_VERSIONS):
            return None

        parts = status_line.split(' ', 2)
        if len(parts) < 3:
            return None

        version = parts[0]
        status_code = parts[1]
        status_message = parts[2] if len(parts) > 2 else ''

        # Parse headers
        headers = {}
        body_start = 1
        for i, line in enumerate(lines[1:], 1):
            if line == '':
                body_start = i + 1
                break
            if ': ' in line:
                key, value = line.split(': ', 1)
                headers[key] = value

        # Extract body
        body = '\r\n'.join(lines[body_start:]) if body_start < len(lines) else ''

        response_info = {
            'type': 'response',
            'version': version,
            'status_code': int(status_code) if status_code.isdigit() else status_code,
            'status_message': status_message,
            'headers': headers,
            'content_type': headers.get('Content-Type', ''),
            'content_length': headers.get('Content-Length', '0'),
            'server': headers.get('Server', ''),
            'body_preview': body[:200] if body else '',
            'has_body': len(body) > 0,
        }

        return response_info

    def _is_suspicious_request(self, request: Dict[str, Any]) -> bool:
        """Detect suspicious HTTP requests."""
        suspicious_patterns = [
            r'(\.\./|\.\.\\)',  # Directory traversal
            r'(union.*select|select.*from)',  # SQL injection
            r'(<script|javascript:)',  # XSS
            r'(cmd\.exe|/bin/bash|/bin/sh)',  # Command injection
            r'(eval\(|exec\()',  # Code execution
            r'(\.\.%2f|\.\.%5c)',  # Encoded directory traversal
        ]

        uri = request.get('uri', '')
        body = request.get('body_preview', '')

        for pattern in suspicious_patterns:
            if re.search(pattern, uri, re.IGNORECASE) or \
               re.search(pattern, body, re.IGNORECASE):
                return True

        # Check for unusual user agents
        user_agent = request.get('user_agent', '').lower()
        suspicious_agents = ['sqlmap', 'nikto', 'nmap', 'masscan', 'metasploit']
        if any(agent in user_agent for agent in suspicious_agents):
            return True

        return False

    def get_requests(self) -> List[Dict[str, Any]]:
        """Get all captured HTTP requests."""
        return self.requests

    def get_responses(self) -> List[Dict[str, Any]]:
        """Get all captured HTTP responses."""
        return self.responses

    def get_urls(self) -> List[str]:
        """Get all extracted URLs."""
        return list(set(self.extracted_urls))

    def get_suspicious_requests(self) -> List[Dict[str, Any]]:
        """Get suspicious HTTP requests."""
        return self.suspicious_requests

    def get_statistics(self) -> Dict[str, Any]:
        """Get HTTP traffic statistics."""
        method_counts = {}
        status_counts = {}

        for req in self.requests:
            method = req.get('method', 'UNKNOWN')
            method_counts[method] = method_counts.get(method, 0) + 1

        for resp in self.responses:
            status = resp.get('status_code', 'UNKNOWN')
            status_counts[str(status)] = status_counts.get(str(status), 0) + 1

        return {
            'total_requests': len(self.requests),
            'total_responses': len(self.responses),
            'unique_urls': len(set(self.extracted_urls)),
            'method_distribution': method_counts,
            'status_distribution': status_counts,
            'suspicious_count': len(self.suspicious_requests),
        }

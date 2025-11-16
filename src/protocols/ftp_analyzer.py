"""
FTP protocol analyzer.
"""

from scapy.all import Packet, TCP, Raw, IP
from typing import Dict, Any, Optional, List
import re


class FTPAnalyzer:
    """
    Analyzes FTP traffic and extracts commands, credentials, and file transfers.
    """

    FTP_COMMANDS = [
        'USER', 'PASS', 'ACCT', 'CWD', 'CDUP', 'SMNT', 'QUIT', 'REIN', 'PORT',
        'PASV', 'TYPE', 'STRU', 'MODE', 'RETR', 'STOR', 'STOU', 'APPE', 'ALLO',
        'REST', 'RNFR', 'RNTO', 'ABOR', 'DELE', 'RMD', 'MKD', 'PWD', 'LIST',
        'NLST', 'SITE', 'SYST', 'STAT', 'HELP', 'NOOP'
    ]

    def __init__(self):
        """Initialize FTP analyzer."""
        self.commands = []
        self.responses = []
        self.credentials = []
        self.file_transfers = []
        self.sessions = {}

    def analyze_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Analyze packet for FTP traffic.

        Args:
            packet: Scapy packet to analyze

        Returns:
            Dictionary with FTP information or None
        """
        if not packet.haslayer(TCP) or not packet.haslayer(Raw):
            return None

        tcp_layer = packet[TCP]

        # FTP control channel uses port 21
        if tcp_layer.dport != 21 and tcp_layer.sport != 21:
            return None

        raw_layer = packet[Raw]
        try:
            payload = raw_layer.load.decode('utf-8', errors='ignore').strip()
        except:
            return None

        if not payload:
            return None

        ftp_info = {
            'src_ip': packet[IP].src if packet.haslayer(IP) else None,
            'dst_ip': packet[IP].dst if packet.haslayer(IP) else None,
            'src_port': tcp_layer.sport,
            'dst_port': tcp_layer.dport,
        }

        # Check if it's an FTP command
        if tcp_layer.dport == 21:
            command_info = self._parse_ftp_command(payload)
            if command_info:
                ftp_info.update(command_info)
                ftp_info['type'] = 'command'
                self.commands.append(ftp_info)

                # Track credentials
                if command_info.get('command') == 'USER':
                    self._track_credential(ftp_info, 'username', command_info.get('args'))
                elif command_info.get('command') == 'PASS':
                    self._track_credential(ftp_info, 'password', command_info.get('args'))

                return ftp_info

        # Check if it's an FTP response
        if tcp_layer.sport == 21:
            response_info = self._parse_ftp_response(payload)
            if response_info:
                ftp_info.update(response_info)
                ftp_info['type'] = 'response'
                self.responses.append(ftp_info)
                return ftp_info

        return None

    def _parse_ftp_command(self, payload: str) -> Optional[Dict[str, Any]]:
        """Parse FTP command."""
        lines = payload.split('\r\n')
        for line in lines:
            if not line:
                continue

            parts = line.split(' ', 1)
            command = parts[0].upper()

            if command in self.FTP_COMMANDS:
                args = parts[1] if len(parts) > 1 else ''

                return {
                    'command': command,
                    'args': args,
                    'raw': line,
                }

        return None

    def _parse_ftp_response(self, payload: str) -> Optional[Dict[str, Any]]:
        """Parse FTP response."""
        lines = payload.split('\r\n')
        for line in lines:
            if not line:
                continue

            # FTP responses start with a 3-digit code
            match = re.match(r'^(\d{3})\s*(.*)', line)
            if match:
                code = int(match.group(1))
                message = match.group(2)

                return {
                    'code': code,
                    'message': message,
                    'raw': line,
                    'category': self._get_response_category(code),
                }

        return None

    @staticmethod
    def _get_response_category(code: int) -> str:
        """Categorize FTP response code."""
        if 100 <= code < 200:
            return 'Positive Preliminary'
        elif 200 <= code < 300:
            return 'Positive Completion'
        elif 300 <= code < 400:
            return 'Positive Intermediate'
        elif 400 <= code < 500:
            return 'Transient Negative Completion'
        elif 500 <= code < 600:
            return 'Permanent Negative Completion'
        return 'Unknown'

    def _track_credential(self, ftp_info: Dict[str, Any], cred_type: str, value: str) -> None:
        """Track FTP credentials."""
        session_key = f"{ftp_info['src_ip']}:{ftp_info['src_port']}"

        if session_key not in self.sessions:
            self.sessions[session_key] = {}

        self.sessions[session_key][cred_type] = value

        # If we have both username and password, add to credentials list
        if 'username' in self.sessions[session_key] and 'password' in self.sessions[session_key]:
            credential = {
                'src_ip': ftp_info['src_ip'],
                'dst_ip': ftp_info['dst_ip'],
                'username': self.sessions[session_key]['username'],
                'password': self.sessions[session_key]['password'],
            }
            if credential not in self.credentials:
                self.credentials.append(credential)

    def get_credentials(self) -> List[Dict[str, Any]]:
        """Get extracted FTP credentials."""
        return self.credentials

    def get_file_transfers(self) -> List[Dict[str, Any]]:
        """Get FTP file transfer information."""
        transfers = []

        for cmd in self.commands:
            if cmd.get('command') in ['RETR', 'STOR', 'APPE', 'STOU']:
                transfers.append({
                    'command': cmd['command'],
                    'filename': cmd.get('args', ''),
                    'src_ip': cmd['src_ip'],
                    'dst_ip': cmd['dst_ip'],
                    'direction': 'download' if cmd['command'] == 'RETR' else 'upload',
                })

        return transfers

    def get_directory_listing(self) -> List[Dict[str, Any]]:
        """Get directory listing commands."""
        listings = []

        for cmd in self.commands:
            if cmd.get('command') in ['LIST', 'NLST', 'PWD']:
                listings.append(cmd)

        return listings

    def get_statistics(self) -> Dict[str, Any]:
        """Get FTP traffic statistics."""
        command_counts = {}
        response_counts = {}

        for cmd in self.commands:
            command = cmd.get('command', 'UNKNOWN')
            command_counts[command] = command_counts.get(command, 0) + 1

        for resp in self.responses:
            code = resp.get('code', 'UNKNOWN')
            response_counts[str(code)] = response_counts.get(str(code), 0) + 1

        return {
            'total_commands': len(self.commands),
            'total_responses': len(self.responses),
            'credentials_found': len(self.credentials),
            'file_transfers': len(self.get_file_transfers()),
            'command_distribution': command_counts,
            'response_distribution': response_counts,
        }

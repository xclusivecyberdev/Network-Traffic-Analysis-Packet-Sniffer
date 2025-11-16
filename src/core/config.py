"""
Configuration management for the packet sniffer.
"""

import yaml
import os
from typing import Dict, Any, Optional


class Config:
    """Configuration handler for packet sniffer."""

    DEFAULT_CONFIG = {
        'capture': {
            'interface': 'eth0',
            'promisc': True,
            'timeout': 1,
            'buffer_size': 65536,
            'packet_count': 0,  # 0 = unlimited
        },
        'analysis': {
            'enabled_protocols': ['http', 'https', 'dns', 'ftp', 'ssh', 'smtp'],
            'deep_inspection': True,
            'extract_files': False,
        },
        'detection': {
            'suspicious_patterns': True,
            'data_exfiltration': True,
            'port_scan_threshold': 20,
            'connection_threshold': 100,
            'data_transfer_threshold': 10485760,  # 10MB
        },
        'visualization': {
            'enabled': True,
            'auto_refresh': 5,
            'chart_types': ['line', 'bar', 'pie'],
        },
        'geoip': {
            'enabled': True,
            'database_path': 'data/GeoLite2-City.mmdb',
        },
        'export': {
            'formats': ['json', 'csv', 'pcap'],
            'output_dir': 'output',
        },
        'logging': {
            'level': 'INFO',
            'file': 'logs/packet_sniffer.log',
        }
    }

    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize configuration.

        Args:
            config_file: Path to YAML configuration file
        """
        self.config = self.DEFAULT_CONFIG.copy()

        if config_file and os.path.exists(config_file):
            self.load_from_file(config_file)

    def load_from_file(self, config_file: str) -> None:
        """Load configuration from YAML file."""
        try:
            with open(config_file, 'r') as f:
                user_config = yaml.safe_load(f)
                self._merge_config(user_config)
        except Exception as e:
            print(f"Error loading config file: {e}")

    def _merge_config(self, user_config: Dict[str, Any]) -> None:
        """Recursively merge user configuration with defaults."""
        def merge(base, override):
            for key, value in override.items():
                if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                    merge(base[key], value)
                else:
                    base[key] = value

        merge(self.config, user_config)

    def get(self, section: str, key: Optional[str] = None, default: Any = None) -> Any:
        """
        Get configuration value.

        Args:
            section: Configuration section
            key: Configuration key within section
            default: Default value if not found

        Returns:
            Configuration value
        """
        if key:
            return self.config.get(section, {}).get(key, default)
        return self.config.get(section, default)

    def set(self, section: str, key: str, value: Any) -> None:
        """Set configuration value."""
        if section not in self.config:
            self.config[section] = {}
        self.config[section][key] = value

    def save_to_file(self, config_file: str) -> None:
        """Save current configuration to YAML file."""
        os.makedirs(os.path.dirname(config_file), exist_ok=True)
        with open(config_file, 'w') as f:
            yaml.dump(self.config, f, default_flow_style=False)

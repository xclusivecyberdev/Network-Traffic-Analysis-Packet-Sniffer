"""
Geo-IP lookup and mapping functionality.
"""

from typing import Dict, Any, Optional
import os


class GeoIPLookup:
    """
    Provides geo-location information for IP addresses.
    """

    def __init__(self, database_path: Optional[str] = None):
        """
        Initialize GeoIP lookup.

        Args:
            database_path: Path to GeoIP database file
        """
        self.database_path = database_path
        self.reader = None
        self.cache = {}

        # Try to load GeoIP database
        if database_path and os.path.exists(database_path):
            try:
                import geoip2.database
                self.reader = geoip2.database.Reader(database_path)
            except ImportError:
                print("Warning: geoip2 library not installed. GeoIP lookups disabled.")
            except Exception as e:
                print(f"Warning: Failed to load GeoIP database: {e}")

    def lookup(self, ip_address: str) -> Dict[str, Any]:
        """
        Lookup geo-location information for IP address.

        Args:
            ip_address: IP address to lookup

        Returns:
            Dictionary with geo-location information
        """
        # Check cache first
        if ip_address in self.cache:
            return self.cache[ip_address]

        result = {
            'ip': ip_address,
            'country': None,
            'country_code': None,
            'city': None,
            'region': None,
            'latitude': None,
            'longitude': None,
            'timezone': None,
            'isp': None,
            'available': False,
        }

        # Skip private/reserved IPs
        if self._is_private_ip(ip_address):
            result['country'] = 'Private/Reserved'
            result['country_code'] = 'XX'
            self.cache[ip_address] = result
            return result

        # Perform lookup if database is available
        if self.reader:
            try:
                response = self.reader.city(ip_address)

                result.update({
                    'country': response.country.name,
                    'country_code': response.country.iso_code,
                    'city': response.city.name,
                    'region': response.subdivisions.most_specific.name if response.subdivisions else None,
                    'latitude': response.location.latitude,
                    'longitude': response.location.longitude,
                    'timezone': response.location.time_zone,
                    'available': True,
                })
            except Exception as e:
                result['error'] = str(e)
        else:
            result['error'] = 'GeoIP database not available'

        # Cache result
        self.cache[ip_address] = result
        return result

    def lookup_bulk(self, ip_addresses: list) -> Dict[str, Dict[str, Any]]:
        """
        Lookup multiple IP addresses.

        Args:
            ip_addresses: List of IP addresses

        Returns:
            Dictionary mapping IPs to their geo-location info
        """
        results = {}
        for ip in ip_addresses:
            results[ip] = self.lookup(ip)
        return results

    def get_country_statistics(self, ip_list: list) -> Dict[str, int]:
        """
        Get statistics on countries from IP list.

        Args:
            ip_list: List of IP addresses

        Returns:
            Dictionary with country counts
        """
        country_counts = {}

        for ip in ip_list:
            info = self.lookup(ip)
            country = info.get('country', 'Unknown')
            country_counts[country] = country_counts.get(country, 0) + 1

        return country_counts

    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private/reserved range."""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return False

            first_octet = int(parts[0])
            second_octet = int(parts[1])

            # Private ranges
            if first_octet == 10:
                return True
            elif first_octet == 172 and 16 <= second_octet <= 31:
                return True
            elif first_octet == 192 and second_octet == 168:
                return True
            elif first_octet == 127:
                return True
            elif first_octet == 169 and second_octet == 254:
                return True
            elif first_octet == 0:
                return True
            elif first_octet >= 224:  # Multicast and reserved
                return True

            return False
        except:
            return True

    def close(self) -> None:
        """Close GeoIP database connection."""
        if self.reader:
            self.reader.close()

    def __del__(self):
        """Cleanup on deletion."""
        self.close()

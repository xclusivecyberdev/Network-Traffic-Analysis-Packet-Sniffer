"""
GeoIP database setup utility.
"""

import os
import requests
import tarfile
import gzip
import shutil


def download_geoip_database():
    """
    Download GeoLite2 City database.

    Note: MaxMind now requires a license key for downloads.
    Users should sign up at https://www.maxmind.com/en/geolite2/signup
    and download the database manually or use their license key.
    """
    print("=" * 80)
    print("GeoIP Database Setup")
    print("=" * 80)
    print()
    print("To use GeoIP features, you need to download the GeoLite2 database.")
    print()
    print("Steps:")
    print("1. Sign up for a free account at: https://www.maxmind.com/en/geolite2/signup")
    print("2. Download GeoLite2-City.mmdb")
    print("3. Place the database file in: data/GeoLite2-City.mmdb")
    print()
    print("Alternatively, you can use the MaxMind geoipupdate tool:")
    print("  https://dev.maxmind.com/geoip/geoipupdate/")
    print()

    # Create data directory
    os.makedirs('data', exist_ok=True)

    print("Data directory created: data/")
    print()
    print("After downloading the database, place it in: data/GeoLite2-City.mmdb")


if __name__ == '__main__':
    download_geoip_database()

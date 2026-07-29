import requests
from typing import Dict, Optional
from src.logger import logger
from src.config import settings

class GeoIPLookup:
    def __init__(self):
        self.api_url = settings.geoip_api_url
        self._cache = {}

    def lookup(self, ip: str) -> Optional[Dict]:
        """
        Looks up geolocation info for an IP address.
        Returns a dictionary with country, city, asn, or None if it fails.
        Gracefully degrades if the API is offline or URL is empty.
        """
        if not self.api_url or not ip:
            return None
        
        # Avoid local IPs
        if ip.startswith("127.") or ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
            return {"country": "Local", "city": "Local", "asn": "Local"}
            
        if ip in self._cache:
            return self._cache[ip]
            
        try:
            # Setting a short timeout to prevent blocking during processing
            response = requests.get(f"{self.api_url}{ip}", timeout=2)
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    result = {
                        "country": data.get("country", "Unknown"),
                        "city": data.get("city", "Unknown"),
                        "asn": data.get("isp", data.get("as", "Unknown"))
                    }
                    self._cache[ip] = result
                    return result
            logger.debug(f"GeoIP API failed for {ip} with status {response.status_code}")
        except requests.RequestException as e:
            logger.debug(f"GeoIP Lookup failed for {ip}: {e}")
            
        # Cache the failure to avoid repeated timeouts
        self._cache[ip] = None
        return None

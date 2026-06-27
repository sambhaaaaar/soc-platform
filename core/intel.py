import os
import requests
import logging
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)

class BaseIntelProvider(ABC):
    @abstractmethod
    def get_reputation(self, ip):
        pass

class AbuseIPDBProvider(BaseIntelProvider):
    def __init__(self, api_key):
        self.api_key = api_key
        self.url = "https://api.abuseipdb.com/api/v2/check"

    def get_reputation(self, ip):
        if not self.api_key or "YOUR_KEY" in self.api_key:
            return None
            
        headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }
        params = {
            'ipAddress': ip,
            'maxAgeInDays': '90'
        }
        
        try:
            # Graceful Degradation: 2 second timeout
            response = requests.get(self.url, headers=headers, params=params, timeout=2.0)
            if response.status_code == 200:
                data = response.json().get('data', {})
                return {
                    'risk_score': data.get('abuseConfidenceScore', 0),
                    'is_malicious': data.get('abuseConfidenceScore', 0) > 50,
                    'source': 'AbuseIPDB',
                    'raw_data': data
                }
            else:
                logger.error(f"AbuseIPDB Error: {response.status_code}")
                return None
        except Exception as e:
            # Graceful Degradation: Log and fail soft
            logger.error(f"AbuseIPDB Timeout/Connection Error: {e}")
            return None

class IntelManager:
    def __init__(self):
        from django.conf import settings
        # Pull API key from environment via settings
        api_key = getattr(settings, 'ABUSEIPDB_API_KEY', os.getenv('ABUSEIPDB_API_KEY'))
        self.providers = [AbuseIPDBProvider(api_key)]

    def enrich_alert(self, alert):
        if not alert.source_ip or alert.source_ip == "-":
            return

        from alerts.models import AlertIntel
        
        # Check if already enriched
        if hasattr(alert, 'intel'):
            return

        for provider in self.providers:
            result = provider.get_reputation(alert.source_ip)
            if result:
                try:
                    AlertIntel.objects.create(
                        alert=alert,
                        source=result['source'],
                        risk_score=result['risk_score'],
                        is_malicious=result['is_malicious'],
                        data=result['raw_data']
                    )
                    return # Successfully enriched with one provider
                except Exception as e:
                    logger.error(f"Failed to save AlertIntel: {e}")

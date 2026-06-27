import urllib.request
import json
import time
from datetime import datetime, timezone

data = {
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "event_type": "suspicious_login",
    "severity": "critical",
    "status": "detected",
    "description": "Live ingestion test event from external agent via API",
    "source_ip": "203.0.113.5",
    "destination_ip": "10.0.0.1",
    "username": "admin_hacker",
    "hostname": "PROD-SERVER-01",
    "country": "Remote"
}

req = urllib.request.Request(
    'http://127.0.0.1:8000/api/ingest/',
    data=json.dumps(data).encode('utf-8'),
    headers={'Content-Type': 'application/json'}
)

try:
    with urllib.request.urlopen(req) as response:
        print(f"Status: {response.status}")
        print(f"Response: {response.read().decode('utf-8')}")
except Exception as e:
    if hasattr(e, 'read'):
        print(f"Error {e.code}: {e.read().decode('utf-8')}")
    else:
        print(f"Connection Error: {e}")

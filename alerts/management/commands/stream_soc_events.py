import random
import time
from datetime import datetime, timezone

from django.core.management.base import BaseCommand

from core.elasticsearch import get_es_client
from alerts.models import TelemetryEvent

SCENARIOS = [
    {
        "event_type": "brute_force",
        "severity": "high",
        "status": "failed",
        "description": "Multiple failed SSH login attempts detected",
        "username": "admin",
        "hostname": "UBUNTU-SERVER-01",
    },
    {
        "event_type": "port_scan",
        "severity": "medium",
        "status": "detected",
        "description": "Sequential TCP port scan detected against monitored host",
        "username": "-",
        "hostname": "FIREWALL-01",
    },
    {
        "event_type": "privilege_escalation",
        "severity": "high",
        "status": "detected",
        "description": "Suspicious sudo activity observed after login failure burst",
        "username": "kiit",
        "hostname": "UBUNTU-SERVER-01",
    },
    {
        "event_type": "malware",
        "severity": "critical",
        "status": "blocked",
        "description": "Outbound connection attempt matched known malware command-and-control pattern",
        "username": "system",
        "hostname": "WORKSTATION-04",
    },
    {
        "event_type": "login_success",
        "severity": "medium",
        "status": "success",
        "description": "Successful login from unusual source after repeated failures",
        "username": "jane.smith",
        "hostname": "UBUNTU-SERVER-01",
    },
    {
        "event_type": "suspicious_process",
        "severity": "high",
        "status": "detected",
        "description": "Suspicious process 'mimikatz.exe' detected in memory",
        "username": "admin",
        "hostname": "WORKSTATION-04",
    },
]


class Command(BaseCommand):
    help = "Stream realistic demo SOC events into Elasticsearch security-events"

    def add_arguments(self, parser):
        parser.add_argument("--interval", type=float, default=5.0)
        parser.add_argument("--once", action="store_true")
        parser.add_argument("--kali-ip", default="192.168.56.20")
        parser.add_argument("--target-ip", default="10.0.0.15")

    def handle(self, *args, **options):
        client = get_es_client()
        interval = options["interval"]
        kali_ip = options["kali_ip"]
        target_ip = options["target_ip"]

        self.stdout.write(self.style.SUCCESS("Streaming SOC demo events to security-events"))
        self.stdout.write("Press Ctrl+C to stop.")

        try:
            while True:
                scenario = random.choice(SCENARIOS)
                now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

                document = {
                    "@timestamp": now,
                    "event_type": scenario["event_type"],
                    "severity": scenario["severity"],
                    "status": scenario["status"],
                    "description": scenario["description"],
                    "source_ip": kali_ip,
                    "destination_ip": target_ip,
                    "username": scenario["username"],
                    "hostname": scenario["hostname"],
                    "country": "Lab Network",
                    "message": (
                        f"{scenario['description']} | source={kali_ip} "
                        f"destination={target_ip} host={scenario['hostname']}"
                    ),
                    "event": {
                        "dataset": scenario["event_type"],
                        "category": "security",
                        "type": scenario["status"],
                    },
                    "source": {"ip": kali_ip},
                    "destination": {"ip": target_ip},
                    "host": {"name": scenario["hostname"]},
                    "user": {"name": scenario["username"]},
                }

                from core.elasticsearch import is_es_online
                if is_es_online():
                    try:
                        response = client.index(index="security-events", document=document)
                        self.stdout.write(
                            f"{now} indexed {scenario['event_type']} "
                            f"{scenario['severity']} {response['_id']}"
                        )
                    except Exception as e:
                        self.stdout.write(
                            self.style.ERROR(f"{now} failed to index event: {e}")
                        )

                try:
                    TelemetryEvent.objects.create(
                        timestamp=now,
                        event_type=scenario["event_type"],
                        severity=scenario["severity"],
                        status=scenario["status"],
                        description=scenario["description"],
                        source_ip=kali_ip,
                        destination_ip=target_ip,
                        username=scenario["username"],
                        hostname=scenario["hostname"],
                        country="Lab Network",
                        raw_data=document,
                    )
                except Exception as e:
                    self.stdout.write(
                        self.style.ERROR(f"{now} failed to save TelemetryEvent: {e}")
                    )

                if options["once"]:
                    break

                time.sleep(interval)
        except KeyboardInterrupt:
            self.stdout.write(self.style.WARNING("Stopped SOC demo event stream."))

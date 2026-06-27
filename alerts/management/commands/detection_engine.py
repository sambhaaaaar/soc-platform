import time
from datetime import datetime, timedelta, timezone

from django.core.management.base import BaseCommand
from django.utils import timezone as django_timezone

from alerts.models import Alert, SuppressionRule
from core.elasticsearch import get_es_client, _normalize_event
from core.intel import IntelManager


class Command(BaseCommand):
    help = "Monitor Elasticsearch events and generate alerts based on security rules."

    def add_arguments(self, parser):
        parser.add_argument("--interval", type=float, default=10.0, help="Polling interval in seconds")
        parser.add_argument("--lookback", type=int, default=1, help="Lookback minutes for first run")

    def handle(self, *args, **options):
        self.stdout.write(self.style.SUCCESS("Starting Detection Engine..."))
        
        interval = options["interval"]
        self.intel_manager = IntelManager()
        # Track the last timestamp we processed
        last_check_time = datetime.now(timezone.utc) - timedelta(minutes=options["lookback"])
        
        self.stdout.write(f"Monitoring since: {last_check_time.isoformat()}")

        try:
            while True:
                now = datetime.now(timezone.utc)
                
                # Cache active suppression rules for this loop
                self.active_suppressions = [
                    rule for rule in SuppressionRule.objects.all() if rule.is_active
                ]
                
                events = self.fetch_new_events(last_check_time)
                
                if events:
                    self.stdout.write(f"Processing {len(events)} new events...")
                    for event in events:
                        self.process_event(event)
                    
                    # Update last check time to the latest event timestamp if available
                    # or just to 'now' to avoid reprocessing
                    last_check_time = now
                
                time.sleep(interval)
        except KeyboardInterrupt:
            self.stdout.write(self.style.WARNING("Detection Engine stopped."))

    def fetch_new_events(self, since):
        from core.elasticsearch import is_es_online
        
        if is_es_online():
            client = get_es_client()
            query = {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gt": since.isoformat(timespec="milliseconds")}}},
                    ]
                }
            }
            
            try:
                response = client.search(
                    index="security-events",
                    body={
                        "query": query,
                        "sort": [{"@timestamp": {"order": "asc"}}],
                        "size": 500
                    },
                    ignore_unavailable=True
                )
                hits = response["hits"]["hits"]
                return [_normalize_event(hit) for hit in hits]
            except Exception as e:
                self.stdout.write(self.style.ERROR(f"ES Fetch Error: {e}"))
                
        # Fallback to SQLite Database
        try:
            self.stdout.write(self.style.WARNING("Elasticsearch offline. Falling back to SQLite..."))
            from alerts.models import TelemetryEvent
            db_events = TelemetryEvent.objects.filter(timestamp__gt=since).order_by('timestamp')[:500]
            
            normalized_events = []
            for e in db_events:
                normalized_events.append({
                    "event_type": e.event_type,
                    "description": e.description[:160],
                    "severity": e.severity,
                    "source_ip": e.source_ip or "-",
                    "dest_ip": e.destination_ip or "-",
                    "username": e.username or "-",
                    "hostname": e.hostname or "-",
                    "country": e.country or "-",
                    "status": e.status,
                    "timestamp": e.timestamp.isoformat() if e.timestamp else "-",
                    "index": "sqlite-fallback",
                    "id": str(e.id),
                })
            return normalized_events
        except Exception as db_e:
            self.stdout.write(self.style.ERROR(f"DB Fetch Error: {db_e}"))
            return []

    def _is_suppressed(self, event):
        """Check if an event matches any active suppression rules"""
        etype = event["event_type"]
        source_ip = event["source_ip"]
        dest_ip = event["dest_ip"]

        # Normalize alert_type for checking
        alert_type = etype
        valid_types = [choice[0] for choice in Alert.AlertType.choices]
        if alert_type not in valid_types:
            mapping = {
                "login_success": "suspicious_login",
                "privilege_escalation": "other",
                "system_log": "other"
            }
            alert_type = mapping.get(alert_type, "other")

        for rule in self.active_suppressions:
            match = True
            if rule.source_ip and rule.source_ip != source_ip:
                match = False
            if rule.destination_ip and rule.destination_ip != dest_ip:
                match = False
            if rule.alert_type and rule.alert_type != alert_type:
                match = False
                
            # If a rule has criteria and ALL criteria match, suppress it
            if match and (rule.source_ip or rule.destination_ip or rule.alert_type):
                return True
                
        return False

    def process_event(self, event):
        if self._is_suppressed(event):
            return

        etype = event["event_type"]
        severity = event["severity"]
        source_ip = event["source_ip"]
        dest_ip = event["dest_ip"]
        description = event["description"]
        message = event.get("description", "").lower()

        # Rule 1: Malware detection (Highest priority)
        if "malware" in etype or "malware" in message or severity == "critical":
            self.create_or_update_alert(
                alert_type="malware",
                severity="critical",
                source_ip=source_ip,
                dest_ip=dest_ip,
                description=description
            )
            return

        # Rule 2: Brute force detection
        if etype == "brute_force" or "brute force" in message or "failed password" in message:
            self.create_or_update_alert(
                alert_type="brute_force",
                severity="high",
                source_ip=source_ip,
                dest_ip=dest_ip,
                description=description
            )
            return

        # Rule 3: Port scan detection
        if etype == "port_scan" or "port scan" in message or "nmap" in message:
            self.create_or_update_alert(
                alert_type="port_scan",
                severity="medium",
                source_ip=source_ip,
                dest_ip=dest_ip,
                description=description
            )
            return

        # Rule 4: Suspicious process / Privilege escalation
        if "privilege_escalation" in etype or "sudo" in message or "suspicious process" in message:
            self.create_or_update_alert(
                alert_type="other",
                severity="high",
                source_ip=source_ip,
                dest_ip=dest_ip,
                description=f"Suspicious Activity: {description}"
            )
            return

        # Rule 5: Blacklisted IP
        if etype == "blacklisted_ip" or "blacklisted" in message:
            self.create_or_update_alert(
                alert_type="blacklisted_ip",
                severity="high",
                source_ip=source_ip,
                dest_ip=dest_ip,
                description=description
            )
            return

        # Fallback: All other High severity events
        if severity == "high":
            self.create_or_update_alert(
                alert_type="other",
                severity="high",
                source_ip=source_ip,
                dest_ip=dest_ip,
                description=description
            )

    def create_or_update_alert(self, alert_type, severity, source_ip, dest_ip, description):
        # Normalize alert_type to match Alert.AlertType choices if possible
        valid_types = [choice[0] for choice in Alert.AlertType.choices]
        if alert_type not in valid_types:
            # Fallback mappings
            mapping = {
                "login_success": "suspicious_login",
                "privilege_escalation": "other",
                "system_log": "other"
            }
            alert_type = mapping.get(alert_type, "other")

        # Deduplication logic: Check for existing active alert with same type and source IP
        # within the last 2 hours
        two_hours_ago = django_timezone.now() - timedelta(hours=2)
        
        existing_alert = Alert.objects.filter(
            alert_type=alert_type,
            source_ip=source_ip,
            status__in=["new", "investigating"],
            timestamp__gte=two_hours_ago
        ).first()

        if existing_alert:
            existing_alert.occurrence_count += 1
            # Keep the highest severity if it changed
            sev_map = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            if sev_map.get(severity, 0) > sev_map.get(existing_alert.severity, 0):
                existing_alert.severity = severity
            
            existing_alert.save()
            self.stdout.write(f"Updated Alert #{existing_alert.id}: {alert_type} from {source_ip} (Count: {existing_alert.occurrence_count})")
            
            # Re-enrich if it's been a while (optional, but good for stale data)
            try:
                self.intel_manager.enrich_alert(existing_alert)
            except:
                pass
        else:
            alert = Alert.objects.create(
                alert_type=alert_type,
                severity=severity,
                source_ip=source_ip,
                destination_ip=dest_ip,
                description=description,
                status="new",
                occurrence_count=1
            )
            self.stdout.write(self.style.SUCCESS(f"Generated NEW Alert #{alert.id}: {alert_type} from {source_ip}"))
            
            # Graceful Degradation: Trigger enrichment but don't fail if it crashes
            try:
                self.intel_manager.enrich_alert(alert)
            except Exception as e:
                self.stdout.write(self.style.WARNING(f"Intel enrichment failed for Alert #{alert.id}: {e}"))

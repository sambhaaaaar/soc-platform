from collections import Counter
import time

from django.conf import settings
from elasticsearch import Elasticsearch

_connection_cache = {
    'status': None,
    'last_checked': 0
}

def is_es_online():
    now = time.time()
    if _connection_cache['status'] is not None and now - _connection_cache['last_checked'] < 15:
        return _connection_cache['status']
    try:
        # Use a short timeout for quick health check check
        client = Elasticsearch(
            settings.ES_HOST,
            basic_auth=(settings.ES_USERNAME, settings.ES_PASSWORD),
            ssl_assert_fingerprint=settings.ES_CA_FINGERPRINT,
            request_timeout=1.0,
        )
        client.info()
        _connection_cache['status'] = True
    except Exception:
        _connection_cache['status'] = False
    _connection_cache['last_checked'] = now
    return _connection_cache['status']



ES_INDEX = "security-events,.ds-logs-*"
DEFAULT_EVENT_SIZE = 250


def get_es_client():
    return Elasticsearch(
        settings.ES_HOST,
        basic_auth=(settings.ES_USERNAME, settings.ES_PASSWORD),
        ssl_assert_fingerprint=settings.ES_CA_FINGERPRINT,
        request_timeout=2.0,
    )


def test_connection():
    try:
        client = get_es_client()
        info = client.info()
        return True, info["version"]["number"]
    except Exception as e:
        return False, str(e)


def _first(value, default="-"):
    if isinstance(value, list):
        return value[0] if value else default
    return value or default


def _nested(source, *keys, default=None):
    current = source
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
    return current if current not in (None, "") else default


def _classify_event(source):
    message = str(source.get("message") or source.get("description") or "").lower()
    event = source.get("event", {})
    category = event.get("category")
    action = str(event.get("action") or source.get("status") or "").lower()

    if "failed password" in message or "authentication failure" in message:
        return "brute_force", "high", "failed"
    if "nmap" in message or "port scan" in message or "scan" in message:
        return "port_scan", "medium", "detected"
    if "malware" in message or "ransomware" in message:
        return "malware", "critical", "blocked"
    if "sudo" in message or "privilege escalation" in message:
        return "privilege_escalation", "high", "detected"
    if "accepted password" in message or "successful login" in message:
        return "login_success", "medium", "success"
    if category:
        if isinstance(category, list):
            category = category[0] if category else "security_event"
        return str(category), "low", action or "log"
    return "system_log", "low", action or "log"


def _normalize_severity(value):
    if isinstance(value, list):
        value = value[0] if value else "low"
    value = str(value or "low").lower()
    mapping = {
        "fatal": "critical",
        "error": "high",
        "err": "high",
        "warning": "medium",
        "warn": "medium",
        "info": "low",
        "notice": "low",
        "debug": "low",
        "trace": "low",
        "log": "low",
    }
    return mapping.get(value, value if value in {"critical", "high", "medium", "low"} else "low")


def _normalize_status(value, default="log"):
    if isinstance(value, list):
        value = value[0] if value else default
    return str(value or default).replace(" ", "_").lower()


def _normalize_event(hit):
    source = hit.get("_source", {})
    event = source.get("event", {})
    host = source.get("host", {})
    user = source.get("user", {})
    src = source.get("source", {})
    dst = source.get("destination", {})

    detected_type, detected_severity, detected_status = _classify_event(source)

    message = (
        source.get("message")
        or source.get("description")
        or _nested(source, "alert", "reason")
        or "Security event"
    )

    severity = (
        source.get("severity")
        or event.get("severity")
        or _nested(source, "log", "level")
        or detected_severity
    )

    event_type = (
        event.get("dataset")
        or event.get("category")
        or source.get("event_type")
        or detected_type
    )

    if isinstance(event_type, list):
        event_type = event_type[0] if event_type else detected_type
    severity = _normalize_severity(severity or detected_severity)
    status = _normalize_status(event.get("type") or source.get("status") or detected_status)

    return {
        "event_type": str(event_type or detected_type).replace(".", "_"),
        "description": str(message)[:160],
        "severity": severity,
        "source_ip": _nested(source, "source", "ip")
        or source.get("source_ip")
        or _first(host.get("ip")),
        "dest_ip": _nested(source, "destination", "ip")
        or source.get("destination_ip")
        or "-",
        "username": _nested(source, "user", "name") or source.get("username") or "-",
        "hostname": _nested(source, "host", "name") or source.get("hostname") or "-",
        "country": _nested(source, "source", "geo", "country_name")
        or source.get("country")
        or _nested(source, "host", "os", "platform")
        or "-",
        "status": status,
        "timestamp": source.get("@timestamp")
        or source.get("timestamp")
        or source.get("created_at")
        or source.get("event_time")
        or "-",
        "index": hit.get("_index", "-"),
        "id": hit.get("_id"),
    }


def get_recent_events(size=DEFAULT_EVENT_SIZE, query=None, severity=None):
    from alerts.models import TelemetryEvent
    from django.db.models import Q
    events = []
    
    if is_es_online():
        try:
            client = get_es_client()
            filters = []

            if query:
                filters.append(
                    {
                        "simple_query_string": {
                            "query": query,
                            "fields": [
                                "message",
                                "description",
                                "host.name",
                                "source.ip",
                                "destination.ip",
                                "user.name",
                                "event.dataset",
                            ],
                            "default_operator": "and",
                        }
                    }
                )

            body = {
                "query": {"bool": {"must": filters or [{"match_all": {}}]}},
                "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
                "size": size,
            }

            response = client.search(index=ES_INDEX, ignore_unavailable=True, body=body)
            events = [_normalize_event(hit) for hit in response["hits"]["hits"]]

            if severity:
                events = [event for event in events if event["severity"] == severity]

        except Exception as e:
            print(f"ES Error: {e}")
            events = []
            
    if not events:
        try:
            db_query = TelemetryEvent.objects.all()
            if query:
                db_query = db_query.filter(
                    Q(description__icontains=query) |
                    Q(event_type__icontains=query) |
                    Q(source_ip__icontains=query) |
                    Q(destination_ip__icontains=query) |
                    Q(hostname__icontains=query) |
                    Q(username__icontains=query)
                )
            if severity:
                db_query = db_query.filter(severity=severity)
                
            db_events = db_query.order_by('-timestamp')[:size]
            for e in db_events:
                events.append({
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
        except Exception as e:
            print(f"DB Error: {e}")

    return events


def get_event_stats():
    from alerts.models import TelemetryEvent
    
    if is_es_online():
        try:
            client = get_es_client()
            count_response = client.count(index=ES_INDEX, ignore_unavailable=True)
            if count_response.get("count", 0) > 0:
                events = get_recent_events(500)
                by_severity = Counter(event["severity"] for event in events)
                by_event_type = Counter(event["event_type"] for event in events)
                by_host = Counter(event["hostname"] for event in events)
                by_index = Counter(event["index"] for event in events)
        
                return {
                    "total": count_response.get("count", len(events)),
                    "by_severity": dict(by_severity.most_common(10)),
                    "by_event_type": dict(by_event_type.most_common(10)),
                    "by_country": dict(by_host.most_common(5)),
                    "by_index": dict(by_index.most_common(5)),
                    "critical": by_severity.get("critical", 0),
                    "high": by_severity.get("high", 0),
                    "medium": by_severity.get("medium", 0),
                    "low": by_severity.get("low", 0),
                }
        except Exception as e:
            print(f"ES Error: {e}")

    # Fallback to DB
    try:
        total = TelemetryEvent.objects.count()
        if total == 0:
            return {}
            
        events = TelemetryEvent.objects.order_by('-timestamp')[:500]
        by_severity = Counter(e.severity for e in events)
        by_event_type = Counter(e.event_type for e in events)
        by_host = Counter(e.hostname or "-" for e in events)
        by_index = Counter(["sqlite-fallback"] * len(events))
        
        return {
            "total": total,
            "by_severity": dict(by_severity.most_common(10)),
            "by_event_type": dict(by_event_type.most_common(10)),
            "by_country": dict(by_host.most_common(5)),
            "by_index": dict(by_index.most_common(5)),
            "critical": by_severity.get("critical", 0),
            "high": by_severity.get("high", 0),
            "medium": by_severity.get("medium", 0),
            "low": by_severity.get("low", 0),
        }
    except Exception as e:
        print(f"DB Error: {e}")
        return {}

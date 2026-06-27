import json
import random

from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.db.models.functions import TruncHour
from django.db.models import Count, Q
from alerts.models import Alert, AlertNote, Incident, SuppressionRule
from accounts.models import SOCUser
from core.elasticsearch import get_recent_events, get_event_stats
from datetime import timedelta
from django.utils import timezone


def _country_to_coords(country_name):
    lookup = {
        'United States': [39.8283, -98.5795],
        'Germany': [51.1657, 10.4515],
        'United Kingdom': [55.3781, -3.4360],
        'France': [46.2276, 2.2137],
        'Canada': [56.1304, -106.3468],
        'Australia': [-25.2744, 133.7751],
        'Brazil': [-14.2350, -51.9253],
        'India': [20.5937, 78.9629],
        'Netherlands': [52.1326, 5.2913],
        'Russia': [61.5240, 105.3188],
        'China': [35.8617, 104.1954],
        'Japan': [36.2048, 138.2529],
        'Mexico': [23.6345, -102.5528],
        'Spain': [40.4637, -3.7492],
        'Italy': [41.8719, 12.5674],
        'Sweden': [60.1282, 18.6435],
        'South Africa': [-30.5595, 22.9375],
        'Nigeria': [9.0820, 8.6753],
        'Ukraine': [48.3794, 31.1656],
    }
    return lookup.get(country_name)


def _build_alerts_dataset():
    return [
        {
            'alert_id': alert.id,
            'severity': alert.severity,
            'alert_type': alert.get_alert_type_display(),
            'source_ip': alert.source_ip,
            'destination_ip': alert.destination_ip,
            'status': alert.status,
            'timestamp': alert.timestamp.isoformat() if alert.timestamp else '',
        }
        for alert in Alert.objects.order_by('-timestamp')[:250]
    ]


def _build_events_dataset():
    return [
        {
            'event_type': event.get('event_type', 'event'),
            'severity': event.get('severity', 'low'),
            'source_ip': event.get('source_ip', '-'),
            'hostname': event.get('hostname', '-'),
            'status': event.get('status', '-'),
            'country': event.get('country', '-'),
            'timestamp': event.get('timestamp', ''),
        }
        for event in get_recent_events(250)
    ]


@login_required
def visualize(request):
    alerts_data = _build_alerts_dataset()
    events_data = _build_events_dataset()

    context = {
        'alerts_data_json': json.dumps(alerts_data),
        'events_data_json': json.dumps(events_data),
        'alerts_count': len(alerts_data),
        'events_count': len(events_data),
    }
    return render(request, 'dashboard/visualize.html', context)


@login_required
def home(request):
    stats = get_event_stats()
    recent_events = get_recent_events(30)
    def _build_graph_data(events_list):
        nodes = [
            {'id': 'internet_gw', 'label': 'Internet GW', 'group': 'infrastructure'},
            {'id': 'fw_1', 'label': 'Firewall Alpha', 'group': 'security'},
            {'id': 'fw_2', 'label': 'Firewall Beta', 'group': 'security'},
            {'id': 'lb_1', 'label': 'Load Balancer', 'group': 'infrastructure'},
            {'id': 'web_1', 'label': 'Web Node 01', 'group': 'internal'},
            {'id': 'web_2', 'label': 'Web Node 02', 'group': 'internal'},
            {'id': 'web_3', 'label': 'Web Node 03', 'group': 'internal'},
            {'id': 'app_1', 'label': 'App Server A', 'group': 'internal'},
            {'id': 'app_2', 'label': 'App Server B', 'group': 'internal'},
            {'id': 'db_master', 'label': 'DB Master', 'group': 'database'},
            {'id': 'db_replica', 'label': 'DB Replica', 'group': 'database'},
            {'id': 'auth_server', 'label': 'Auth Server', 'group': 'security'},
        ]
        edges = [
            {'from': 'internet_gw', 'to': 'fw_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'internet_gw', 'to': 'fw_2', 'color': {'color': '#1a1a1a'}},
            {'from': 'fw_1', 'to': 'lb_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'fw_2', 'to': 'lb_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'lb_1', 'to': 'web_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'lb_1', 'to': 'web_2', 'color': {'color': '#1a1a1a'}},
            {'from': 'lb_1', 'to': 'web_3', 'color': {'color': '#1a1a1a'}},
            {'from': 'web_1', 'to': 'app_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'web_2', 'to': 'app_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'web_3', 'to': 'app_2', 'color': {'color': '#1a1a1a'}},
            {'from': 'app_1', 'to': 'db_master', 'color': {'color': '#1a1a1a'}},
            {'from': 'app_2', 'to': 'db_master', 'color': {'color': '#1a1a1a'}},
            {'from': 'db_master', 'to': 'db_replica', 'color': {'color': '#1a1a1a'}},
            {'from': 'app_1', 'to': 'auth_server', 'color': {'color': '#1a1a1a'}},
            {'from': 'app_2', 'to': 'auth_server', 'color': {'color': '#1a1a1a'}},
        ]
        target_ids = ['internet_gw', 'fw_1', 'web_1', 'web_2']
        attacker_ips = set()
        
        for event in events_list:
            src_ip = event.get('source_ip', '-')
            if src_ip == '-' or src_ip in attacker_ips:
                continue
            attacker_ips.add(src_ip)
            nodes.append({
                'id': src_ip,
                'label': f"{src_ip}\n{event.get('country', 'Unknown')}",
                'group': 'attacker',
                'title': event.get('event_type', 'Unknown Event')
            })
            sev = event.get('severity', 'low')
            color = '#00ff66'
            if sev == 'critical': color = '#ff3333'
            elif sev == 'high': color = '#ffcc00'
            elif sev == 'medium': color = '#ff8800'
            
            edges.append({
                'from': src_ip,
                'to': random.choice(target_ids),
                'color': {'color': color},
                'title': event.get('event_type', 'Attack')
            })
            
        return {'nodes': nodes, 'edges': edges}

    graph_data = _build_graph_data(recent_events)

    context = {
        'alert_count': Alert.objects.count(),
        'open_incident_count': Incident.objects.exclude(status='resolved').count(),
        'critical_alert_count': Alert.objects.filter(severity='critical').count(),
        'event_count': stats.get('total', 0),
        'es_connected': bool(stats),
        'recent_events': recent_events[:12],
        'graph_data_json': json.dumps(graph_data),
        'active_incidents': Incident.objects.exclude(status='resolved').order_by('-created_at')[:5],
        'critical_alerts': Alert.objects.filter(severity='critical').order_by('-timestamp')[:5],
        'system_status': {
            'elasticsearch': 'Online' if bool(stats) else 'Offline',
            'detection_engine': 'Healthy',
            'threat_intel': 'Connected',
        },
    }
    return render(request, 'dashboard/home.html', context)


@login_required
def overview(request):
    alerts = Alert.objects.all().order_by('-timestamp')
    incidents = Incident.objects.exclude(status='resolved').order_by('-created_at')[:5]
    es_stats = get_event_stats()
    es_events = get_recent_events(10)

    last_24h = timezone.now() - timedelta(hours=24)
    trend_data = Alert.objects.filter(timestamp__gte=last_24h)\
        .annotate(hour=TruncHour('timestamp'))\
        .values('hour')\
        .annotate(count=Count('id'))\
        .order_by('hour')

    context = {
        'total_alerts':       Alert.objects.count(),
        'critical_alerts':    es_stats.get('critical', Alert.objects.filter(severity='critical').count()),
        'high_alerts':        es_stats.get('high', Alert.objects.filter(severity='high').count()),
        'new_alerts':         Alert.objects.filter(status='new').count(),
        'medium_alerts':      es_stats.get('medium', Alert.objects.filter(severity='medium').count()),
        'low_alerts':         es_stats.get('low', Alert.objects.filter(severity='low').count()),
        'brute_force_count':  es_stats.get('by_event_type', {}).get('brute_force', Alert.objects.filter(alert_type='brute_force').count()),
        'port_scan_count':    es_stats.get('by_event_type', {}).get('port_scan', Alert.objects.filter(alert_type='port_scan').count()),
        'blacklisted_count':  es_stats.get('by_event_type', {}).get('blacklisted_ip', Alert.objects.filter(alert_type='blacklisted_ip').count()),
        'suspicious_count':   es_stats.get('by_event_type', {}).get('login_success', Alert.objects.filter(alert_type='suspicious_login').count()),
        'malware_count':      es_stats.get('by_event_type', {}).get('malware', Alert.objects.filter(alert_type='malware').count()),
        'recent_alerts':      alerts[:10],
        'active_incidents':   incidents,
        'es_events_total':    es_stats.get('total', 0),
        'recent_es_events':   es_events,
        'es_connected':       bool(es_stats),
        'trend_labels':       [t['hour'].strftime('%H:00') for t in trend_data],
        'trend_values':       [t['count'] for t in trend_data],
    }
    return render(request, 'dashboard/index.html', context)


@login_required
def incident_list(request):
    incidents = Incident.objects.all()
    context = {
        'incidents': incidents,
        'open_count': incidents.filter(status='open').count(),
        'in_progress_count': incidents.filter(status='in_progress').count()
    }
    return render(request, 'dashboard/incident_list.html', context)


@login_required
def incident_detail(request, incident_id):
    incident = get_object_or_404(Incident, id=incident_id)
    alerts = incident.alerts.all()
    analysts = SOCUser.objects.filter(is_active=True)
    context = {
        'incident': incident,
        'alerts': alerts,
        'analysts': analysts
    }
    return render(request, 'dashboard/incident_detail.html', context)


@login_required
def escalate_to_incident(request, alert_id):
    if request.method == 'POST':
        alert = get_object_or_404(Alert, id=alert_id)
        
        # Check if we are adding to existing incident
        incident_id = request.POST.get('incident_id')
        if incident_id:
            incident = get_object_or_404(Incident, id=incident_id)
        else:
            # Create new incident
            title = f"Investigation: {alert.get_alert_type_display()} from {alert.source_ip}"
            incident = Incident.objects.create(
                title=title,
                severity=alert.severity,
                description=f"Escalated from Alert #{alert.id}. Initial observation: {alert.description}"
            )
            
        alert.incident = incident
        alert.save()
        return redirect('incident_detail', incident_id=incident.id)
    return redirect('alert_detail', alert_id=alert_id)


@login_required
def update_incident_status(request, incident_id):
    if request.method == 'POST':
        incident = get_object_or_404(Incident, id=incident_id)
        new_status = request.POST.get('status')
        if new_status in [s[0] for s in Incident.Status.choices]:
            incident.status = new_status
            incident.save()
    return redirect('incident_detail', incident_id=incident_id)

@login_required
def block_incident_ip(request, incident_id):
    if request.method == 'POST':
        incident = get_object_or_404(Incident, id=incident_id)
        target_ip = request.POST.get('target_ip')
        if target_ip:
            from alerts.models import AgentTask
            AgentTask.objects.create(
                command="BLOCK_IP",
                target=target_ip,
                created_by=request.user
            )
            # Add a note to the incident
            incident.description += f"\n\n[SYSTEM] Action taken: Queued BLOCK_IP for {target_ip}."
            incident.save()
    return redirect('incident_detail', incident_id=incident_id)


@login_required
def alert_detail(request, alert_id):
    alert = get_object_or_404(Alert, id=alert_id)
    notes = alert.notes.all()
    analysts = SOCUser.objects.filter(is_active=True)
    open_incidents = Incident.objects.exclude(status='resolved')
    
    # Timeline View: pull ES logs related to this alert
    query = f"{alert.source_ip}"
    if alert.alert_type != 'other':
        query += f" {alert.alert_type.replace('_', ' ')}"
        
    timeline = get_recent_events(size=50, query=query)

    context = {
        'alert': alert,
        'notes': notes,
        'analysts': analysts,
        'timeline': timeline,
        'open_incidents': open_incidents
    }
    return render(request, 'dashboard/alert_detail.html', context)


@login_required
def add_alert_note(request, alert_id):
    if request.method == 'POST':
        alert = get_object_or_404(Alert, id=alert_id)
        content = request.POST.get('content')
        if content:
            AlertNote.objects.create(
                alert=alert,
                user=request.user,
                content=content
            )
    return redirect('alert_detail', alert_id=alert_id)


@login_required
def assign_alert(request, alert_id):
    if request.method == 'POST':
        alert = get_object_or_404(Alert, id=alert_id)
        user_id = request.POST.get('user_id')
        if user_id:
            user = get_object_or_404(SOCUser, id=user_id)
            alert.assigned_to = user
        else:
            alert.assigned_to = None
        alert.save()
    return redirect('alert_detail', alert_id=alert_id)


@login_required
def update_alert_status(request, alert_id):
    if request.method == 'POST':
        alert      = get_object_or_404(Alert, id=alert_id)
        new_status = request.POST.get('status')
        if new_status in ['new', 'investigating', 'resolved', 'false_positive']:
            alert.status = new_status
            alert.save()
    return redirect('alert_detail', alert_id=alert_id)


@login_required
def suppression_list(request):
    rules = SuppressionRule.objects.all()
    context = {
        'rules': rules,
        'active_count': sum(1 for r in rules if r.is_active)
    }
    return render(request, 'dashboard/suppression_list.html', context)


@login_required
def add_suppression_rule(request):
    if request.method == 'POST':
        source_ip = request.POST.get('source_ip')
        alert_type = request.POST.get('alert_type')
        reason = request.POST.get('reason')
        duration = request.POST.get('duration')
        
        # We allow suppressing just by IP, just by type, or both.
        # But we require at least one criteria.
        if not source_ip and not alert_type:
            # Fallback - handle error in real app
            return redirect('suppression_list')
            
        SuppressionRule.objects.create(
            source_ip=source_ip if source_ip else None,
            alert_type=alert_type if alert_type else None,
            reason=reason or 'Added via Quick Suppress',
            duration=duration,
            created_by=request.user
        )
        
        # If redirected from alert detail, go back there
        next_url = request.POST.get('next')
        if next_url:
            return redirect(next_url)
            
    return redirect('suppression_list')


@login_required
def delete_suppression_rule(request, rule_id):
    if request.method == 'POST':
        rule = get_object_or_404(SuppressionRule, id=rule_id)
        rule.delete()
    return redirect('suppression_list')


@login_required
def events(request):
    query = request.GET.get('q')
    severity = request.GET.get('severity')
    raw_events = get_recent_events(250, query=query, severity=severity)
    stats      = get_event_stats()

    context = {
        'events':       raw_events,
        'total_events': stats.get('total', 0),
        'by_severity':  stats.get('by_severity', {}),
        'by_type':      stats.get('by_event_type', {}),
        'by_country':   stats.get('by_country', {}),
        'by_index':     stats.get('by_index', {}),
        'query':        query or '',
        'selected_severity': severity or '',
        'es_connected': bool(stats),
    }
    return render(request, 'dashboard/events.html', context)

@login_required
def alerts_list(request):
    severity = request.GET.get('severity')
    status   = request.GET.get('status')
    
    alerts = Alert.objects.all().order_by('-timestamp')
    
    if severity:
        alerts = alerts.filter(severity=severity)
    if status:
        alerts = alerts.filter(status=status)

    context = {
        'alerts':          alerts,
        'total':           Alert.objects.count(),
        'new_count':       Alert.objects.filter(status='new').count(),
        'critical_count':  Alert.objects.filter(severity='critical').count(),
        'selected_severity': severity,
        'selected_status':   status,
    }
    return render(request, 'dashboard/alerts_list.html', context)


@login_required
def threat_map(request):
    recent_events = get_recent_events(100)
    def _build_graph_data(events_list):
        nodes = [
            {'id': 'internet_gw', 'label': 'Internet GW', 'group': 'infrastructure'},
            {'id': 'fw_1', 'label': 'Firewall Alpha', 'group': 'security'},
            {'id': 'fw_2', 'label': 'Firewall Beta', 'group': 'security'},
            {'id': 'lb_1', 'label': 'Load Balancer', 'group': 'infrastructure'},
            {'id': 'web_1', 'label': 'Web Node 01', 'group': 'internal'},
            {'id': 'web_2', 'label': 'Web Node 02', 'group': 'internal'},
            {'id': 'web_3', 'label': 'Web Node 03', 'group': 'internal'},
            {'id': 'app_1', 'label': 'App Server A', 'group': 'internal'},
            {'id': 'app_2', 'label': 'App Server B', 'group': 'internal'},
            {'id': 'db_master', 'label': 'DB Master', 'group': 'database'},
            {'id': 'db_replica', 'label': 'DB Replica', 'group': 'database'},
            {'id': 'auth_server', 'label': 'Auth Server', 'group': 'security'},
        ]
        edges = [
            {'from': 'internet_gw', 'to': 'fw_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'internet_gw', 'to': 'fw_2', 'color': {'color': '#1a1a1a'}},
            {'from': 'fw_1', 'to': 'lb_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'fw_2', 'to': 'lb_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'lb_1', 'to': 'web_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'lb_1', 'to': 'web_2', 'color': {'color': '#1a1a1a'}},
            {'from': 'lb_1', 'to': 'web_3', 'color': {'color': '#1a1a1a'}},
            {'from': 'web_1', 'to': 'app_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'web_2', 'to': 'app_1', 'color': {'color': '#1a1a1a'}},
            {'from': 'web_3', 'to': 'app_2', 'color': {'color': '#1a1a1a'}},
            {'from': 'app_1', 'to': 'db_master', 'color': {'color': '#1a1a1a'}},
            {'from': 'app_2', 'to': 'db_master', 'color': {'color': '#1a1a1a'}},
            {'from': 'db_master', 'to': 'db_replica', 'color': {'color': '#1a1a1a'}},
            {'from': 'app_1', 'to': 'auth_server', 'color': {'color': '#1a1a1a'}},
            {'from': 'app_2', 'to': 'auth_server', 'color': {'color': '#1a1a1a'}},
        ]
        target_ids = ['internet_gw', 'fw_1', 'web_1', 'web_2']
        attacker_ips = set()
        
        for event in events_list:
            src_ip = event.get('source_ip', '-')
            if src_ip == '-' or src_ip in attacker_ips:
                continue
            attacker_ips.add(src_ip)
            nodes.append({
                'id': src_ip,
                'label': f"{src_ip}\n{event.get('country', 'Unknown')}",
                'group': 'attacker',
                'title': event.get('event_type', 'Unknown Event')
            })
            sev = event.get('severity', 'low')
            color = '#00ff66'
            if sev == 'critical': color = '#ff3333'
            elif sev == 'high': color = '#ffcc00'
            elif sev == 'medium': color = '#ff8800'
            
            edges.append({
                'from': src_ip,
                'to': random.choice(target_ids),
                'color': {'color': color},
                'title': event.get('event_type', 'Attack')
            })
            
        return {'nodes': nodes, 'edges': edges}

    graph_data = _build_graph_data(recent_events)
    context = {
        'graph_data_json': json.dumps(graph_data),
    }
    return render(request, 'dashboard/threat_map.html', context)


@login_required
def threat_hunting(request):
    query = request.GET.get('q', '').strip()
    results_events = []
    results_alerts = []
    
    if query:
        results_events = get_recent_events(size=100, query=query)
        results_alerts = Alert.objects.filter(
            Q(source_ip=query) |
            Q(destination_ip=query) |
            Q(description__icontains=query) |
            Q(alert_type__icontains=query)
        )[:100]
        
    context = {
        'query': query,
        'events': results_events,
        'alerts': results_alerts,
    }
    return render(request, 'dashboard/threat_hunting.html', context)

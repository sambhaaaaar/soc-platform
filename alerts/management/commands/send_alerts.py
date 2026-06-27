from django.core.management.base import BaseCommand
from alerts.models import Alert
import random
from datetime import timedelta
from django.utils import timezone


class Command(BaseCommand):
    help = 'Seed database with realistic sample alerts'

    def handle(self, *args, **kwargs):
        Alert.objects.all().delete()
        
        sample_alerts = [
            {
                'source_ip': '192.168.1.105',
                'destination_ip': '10.0.0.5',
                'alert_type': 'brute_force',
                'severity': 'high',
                'status': 'new',
                'description': '27 failed login attempts from same IP within 4 minutes',
                'occurrence_count': 27,
            },
            {
                'source_ip': '45.33.32.156',
                'destination_ip': '10.0.0.1',
                'alert_type': 'port_scan',
                'severity': 'medium',
                'status': 'investigating',
                'description': 'Sequential port scan across 1024 ports in under 60 seconds',
                'occurrence_count': 1,
            },
            {
                'source_ip': '185.220.101.45',
                'destination_ip': '10.0.0.8',
                'alert_type': 'blacklisted_ip',
                'severity': 'critical',
                'status': 'new',
                'description': 'Connection attempt from known Tor exit node',
                'occurrence_count': 3,
            },
            {
                'source_ip': '10.0.0.22',
                'destination_ip': '10.0.0.1',
                'alert_type': 'suspicious_login',
                'severity': 'medium',
                'status': 'new',
                'description': 'Login attempt outside business hours from internal IP',
                'occurrence_count': 1,
            },
            {
                'source_ip': '203.0.113.42',
                'destination_ip': '10.0.0.15',
                'alert_type': 'malware',
                'severity': 'critical',
                'status': 'investigating',
                'description': 'Malicious payload detected in outbound traffic to C2 server',
                'occurrence_count': 5,
            },
            {
                'source_ip': '198.51.100.23',
                'destination_ip': '10.0.0.3',
                'alert_type': 'brute_force',
                'severity': 'high',
                'status': 'resolved',
                'description': 'SSH brute force attack blocked after 43 attempts',
                'occurrence_count': 43,
            },
            {
                'source_ip': '10.0.0.55',
                'destination_ip': '10.0.0.1',
                'alert_type': 'port_scan',
                'severity': 'low',
                'status': 'resolved',
                'description': 'Internal network scan — confirmed as IT maintenance',
                'occurrence_count': 1,
            },
            {
                'source_ip': '91.108.4.201',
                'destination_ip': '10.0.0.12',
                'alert_type': 'blacklisted_ip',
                'severity': 'critical',
                'status': 'new',
                'description': 'Known ransomware distribution IP attempting connection',
                'occurrence_count': 7,
            },
            {
                'source_ip': '172.16.0.44',
                'destination_ip': '10.0.0.9',
                'alert_type': 'suspicious_login',
                'severity': 'high',
                'status': 'new',
                'description': 'Multiple failed logins followed by successful login from new location',
                'occurrence_count': 8,
            },
            {
                'source_ip': '185.156.73.11',
                'destination_ip': '10.0.0.6',
                'alert_type': 'malware',
                'severity': 'critical',
                'status': 'new',
                'description': 'Ransomware signature detected in uploaded file',
                'occurrence_count': 1,
            },
        ]

        # create alerts with slightly different timestamps
        for i, alert_data in enumerate(sample_alerts):
            Alert.objects.create(
                **alert_data,
                timestamp=timezone.now() - timedelta(minutes=i*15)
            )

        self.stdout.write(
            self.style.SUCCESS(f'Successfully created {len(sample_alerts)} sample alerts')
        )
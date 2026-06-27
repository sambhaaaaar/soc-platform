from django.db import models
from accounts.models import SOCUser


class Incident(models.Model):
    class Status(models.TextChoices):
        OPEN        = 'open',        'Open'
        IN_PROGRESS = 'in_progress', 'In Progress'
        CONTAINED   = 'contained',   'Contained'
        RESOLVED    = 'resolved',    'Resolved'

    class Severity(models.TextChoices):
        CRITICAL = 'critical', 'Critical'
        HIGH     = 'high',     'High'
        MEDIUM   = 'medium',   'Medium'
        LOW      = 'low',      'Low'

    title       = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    status      = models.CharField(max_length=20, choices=Status.choices, default=Status.OPEN)
    severity    = models.CharField(max_length=20, choices=Severity.choices, default=Severity.MEDIUM)
    assigned_to = models.ForeignKey(SOCUser, on_delete=models.SET_NULL, null=True, blank=True, related_name='assigned_incidents')
    created_at  = models.DateTimeField(auto_now_add=True)
    updated_at  = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"INC-{self.id}: {self.title}"

    @property
    def alert_count(self):
        return self.alerts.count()


class Alert(models.Model):

    class Severity(models.TextChoices):
        CRITICAL       = 'critical',  'Critical'
        HIGH           = 'high',      'High'
        MEDIUM         = 'medium',    'Medium'
        LOW            = 'low',       'Low'

    class Status(models.TextChoices):
        NEW            = 'new',            'New'
        INVESTIGATING  = 'investigating',  'Investigating'
        RESOLVED       = 'resolved',       'Resolved'
        FALSE_POSITIVE = 'false_positive', 'False Positive'

    class AlertType(models.TextChoices):
        BRUTE_FORCE      = 'brute_force',      'Brute Force'
        PORT_SCAN        = 'port_scan',         'Port Scan'
        BLACKLISTED_IP   = 'blacklisted_ip',    'Blacklisted IP'
        SUSPICIOUS_LOGIN = 'suspicious_login',  'Suspicious Login'
        MALWARE          = 'malware',           'Malware'
        OTHER            = 'other',             'Other'

    source_ip        = models.GenericIPAddressField(null=True, blank=True)
    destination_ip   = models.GenericIPAddressField(null=True, blank=True)
    alert_type       = models.CharField(max_length=30, choices=AlertType.choices, default=AlertType.OTHER)
    severity         = models.CharField(max_length=20, choices=Severity.choices, default=Severity.MEDIUM)
    status           = models.CharField(max_length=20, choices=Status.choices, default=Status.NEW)
    description      = models.TextField(blank=True)
    occurrence_count = models.IntegerField(default=1)
    timestamp        = models.DateTimeField(auto_now_add=True)
    assigned_to      = models.ForeignKey(
                           SOCUser,
                           on_delete=models.SET_NULL,
                           null=True,
                           blank=True,
                           related_name='assigned_alerts'
                       )
    incident         = models.ForeignKey(
                           Incident,
                           on_delete=models.SET_NULL,
                           null=True,
                           blank=True,
                           related_name='alerts'
                       )

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"[{self.severity.upper()}] {self.alert_type} from {self.source_ip}"


class AlertNote(models.Model):
    alert     = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name='notes')
    user      = models.ForeignKey(SOCUser, on_delete=models.SET_NULL, null=True)
    content   = models.TextField()
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"Note by {self.user} on Alert #{self.alert.id}"


class AlertIntel(models.Model):
    alert       = models.OneToOneField(Alert, on_delete=models.CASCADE, related_name='intel')
    source      = models.CharField(max_length=50, default='AbuseIPDB')
    risk_score  = models.IntegerField(default=0)
    is_malicious = models.BooleanField(default=False)
    data        = models.JSONField(default=dict)
    timestamp   = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Intel for Alert #{self.alert.id} (Score: {self.risk_score})"

class SuppressionRule(models.Model):
    class Expiration(models.TextChoices):
        HOURS_24  = '24h',       '24 Hours'
        DAYS_7    = '7d',        '7 Days'
        DAYS_30   = '30d',       '30 Days'
        PERMANENT = 'permanent', 'Permanent'

    source_ip      = models.GenericIPAddressField(null=True, blank=True, help_text="Mute alerts originating from this IP")
    destination_ip = models.GenericIPAddressField(null=True, blank=True, help_text="Mute alerts targeting this IP")
    alert_type     = models.CharField(max_length=30, choices=Alert.AlertType.choices, null=True, blank=True, help_text="Mute specific types of alerts")
    
    reason         = models.CharField(max_length=200, help_text="Why is this being suppressed?")
    created_by     = models.ForeignKey(SOCUser, on_delete=models.SET_NULL, null=True, related_name='suppressions_created')
    created_at     = models.DateTimeField(auto_now_add=True)
    
    duration       = models.CharField(max_length=20, choices=Expiration.choices, default=Expiration.HOURS_24)
    expires_at     = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"Rule #{self.id} - Source: {self.source_ip} Type: {self.alert_type}"

    @property
    def is_active(self):
        from django.utils import timezone
        if self.duration == self.Expiration.PERMANENT:
            return True
        if self.expires_at and timezone.now() > self.expires_at:
            return False
        return True

    def save(self, *args, **kwargs):
        from django.utils import timezone
        from datetime import timedelta
        
        if not self.expires_at and self.duration != self.Expiration.PERMANENT:
            now = timezone.now()
            if self.duration == self.Expiration.HOURS_24:
                self.expires_at = now + timedelta(hours=24)
            elif self.duration == self.Expiration.DAYS_7:
                self.expires_at = now + timedelta(days=7)
            elif self.duration == self.Expiration.DAYS_30:
                self.expires_at = now + timedelta(days=30)
                
        super().save(*args, **kwargs)

class AgentTask(models.Model):
    class Status(models.TextChoices):
        PENDING   = 'pending',   'Pending'
        COMPLETED = 'completed', 'Completed'
        FAILED    = 'failed',    'Failed'

    command     = models.CharField(max_length=50) # e.g. "BLOCK_IP"
    target      = models.CharField(max_length=200) # e.g. "192.168.1.50"
    status      = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)
    created_at  = models.DateTimeField(auto_now_add=True)
    executed_at = models.DateTimeField(null=True, blank=True)
    result      = models.TextField(blank=True)
    created_by  = models.ForeignKey(SOCUser, on_delete=models.SET_NULL, null=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"Task {self.id}: {self.command} {self.target} ({self.status})"

class TelemetryEvent(models.Model):
    timestamp = models.DateTimeField()
    event_type = models.CharField(max_length=100)
    severity = models.CharField(max_length=20)
    status = models.CharField(max_length=50)
    description = models.TextField(blank=True)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True)
    username = models.CharField(max_length=100, blank=True)
    hostname = models.CharField(max_length=100, blank=True)
    country = models.CharField(max_length=100, blank=True)
    raw_data = models.JSONField(default=dict)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} - {self.event_type} - {self.source_ip}"
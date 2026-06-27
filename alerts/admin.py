from django.contrib import admin

from django.contrib import admin
from .models import Alert

@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display  = ['alert_type', 'severity', 'status', 'source_ip', 'destination_ip', 'timestamp', 'assigned_to']
    list_filter   = ['severity', 'status', 'alert_type']
    search_fields = ['source_ip', 'destination_ip', 'description']

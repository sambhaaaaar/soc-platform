from rest_framework import serializers
from .models import Alert
from accounts.models import SOCUser


class AlertSerializer(serializers.ModelSerializer):
    assigned_to_name = serializers.SerializerMethodField()

    class Meta:
        model  = Alert
        fields = [
            'id',
            'source_ip',
            'destination_ip',
            'alert_type',
            'severity',
            'status',
            'description',
            'occurrence_count',
            'timestamp',
            'assigned_to',
            'assigned_to_name',
        ]
        read_only_fields = ['timestamp']

    def get_assigned_to_name(self, obj):
        if obj.assigned_to:
            return obj.assigned_to.full_name
        return None

class TelemetryIngestSerializer(serializers.Serializer):
    timestamp = serializers.DateTimeField(required=False)
    event_type = serializers.CharField(max_length=100)
    severity = serializers.ChoiceField(choices=['low', 'medium', 'high', 'critical'])
    status = serializers.CharField(max_length=50, required=False, default='log')
    description = serializers.CharField(max_length=1000)
    source_ip = serializers.IPAddressField(required=False, allow_null=True)
    destination_ip = serializers.IPAddressField(required=False, allow_null=True)
    username = serializers.CharField(max_length=255, required=False, allow_blank=True)
    hostname = serializers.CharField(max_length=255, required=False, allow_blank=True)
    country = serializers.CharField(max_length=100, required=False, allow_blank=True)
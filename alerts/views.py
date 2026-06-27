from django.shortcuts import render

from rest_framework import viewsets, filters, status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny
from .models import Alert, TelemetryEvent
from .serializers import AlertSerializer
from django.utils import timezone
from datetime import datetime
from core.elasticsearch import get_es_client, is_es_online


class AlertViewSet(viewsets.ModelViewSet):
    queryset           = Alert.objects.all()
    serializer_class   = AlertSerializer
    permission_classes = [IsAuthenticated]
    filter_backends    = [filters.SearchFilter, filters.OrderingFilter]
    search_fields      = ['source_ip', 'destination_ip', 'description']
    ordering_fields    = ['timestamp', 'severity']

    def get_queryset(self):
        queryset = Alert.objects.all()
        severity = self.request.query_params.get('severity')
        status   = self.request.query_params.get('status')

        if severity:
            queryset = queryset.filter(severity=severity)
        if status:
            queryset = queryset.filter(status=status)

        return queryset


class IngestTelemetryView(APIView):
    # Enforcing authentication per security rules
    permission_classes = [IsAuthenticated]

    def post(self, request, *args, **kwargs):
        from .serializers import TelemetryIngestSerializer
        
        serializer = TelemetryIngestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
            
        data = serializer.validated_data
        
        parsed_timestamp = data.get('timestamp') or timezone.now()
        event_type = data.get('event_type')
        severity = data.get('severity')
        status_val = data.get('status')
        description = data.get('description')
        source_ip = data.get('source_ip')
        destination_ip = data.get('destination_ip')
        username = data.get('username')
        hostname = data.get('hostname')
        country = data.get('country')

        # 1. Persist to SQLite
        try:
            TelemetryEvent.objects.create(
                timestamp=parsed_timestamp,
                event_type=event_type,
                severity=severity,
                status=status_val,
                description=description,
                source_ip=source_ip,
                destination_ip=destination_ip,
                username=username,
                hostname=hostname,
                country=country,
                raw_data=data
            )
        except Exception as e:
            return Response({"error": f"Failed to save to database: {str(e)}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        # 2. Push to Elasticsearch if online
        if is_es_online():
            try:
                client = get_es_client()
                
                # Format exactly like stream_soc_events
                document = {
                    "@timestamp": parsed_timestamp.isoformat(),
                    "event_type": event_type,
                    "severity": severity,
                    "status": status_val,
                    "description": description,
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "username": username,
                    "hostname": hostname,
                    "country": country,
                    "message": f"{description} | source={source_ip} destination={destination_ip} host={hostname}",
                    "event": {
                        "dataset": event_type,
                        "category": "security",
                        "type": status_val,
                    },
                    "source": {"ip": source_ip} if source_ip else {},
                    "destination": {"ip": destination_ip} if destination_ip else {},
                    "host": {"name": hostname} if hostname else {},
                    "user": {"name": username} if username else {},
                }

                client.index(index="security-events", document=document)
            except Exception as e:
                # We do not fail the request if ES fails, since SQLite succeeded
                print(f"Failed to push to ES: {e}")

        return Response({"status": "success", "message": "Telemetry ingested successfully"}, status=status.HTTP_201_CREATED)
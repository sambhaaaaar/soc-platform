from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import AlertViewSet, IngestTelemetryView

router = DefaultRouter()
router.register(r'alerts', AlertViewSet)

urlpatterns = [
    path('', include(router.urls)),
    path('ingest/', IngestTelemetryView.as_view(), name='ingest-telemetry'),
]
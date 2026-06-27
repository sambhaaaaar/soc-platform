from django.urls import path
from . import api

urlpatterns = [
    path('telemetry/', api.telemetry_ingest, name='api_telemetry'),
    path('tasks/', api.poll_tasks, name='api_poll_tasks'),
    path('tasks/<int:task_id>/complete/', api.complete_task, name='api_complete_task'),
]

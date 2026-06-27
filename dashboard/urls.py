from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='dashboard'),
    path('threat-map/', views.threat_map, name='threat_map'),
    path('threat-hunting/', views.threat_hunting, name='threat_hunting'),
    path('monitoring/overview/', views.overview, name='monitoring_overview'),
    path('events/', views.events, name='events'),
    
    # Alerts
    path('alerts-list/', views.alerts_list, name='alerts_list'),
    path('alerts/<int:alert_id>/', views.alert_detail, name='alert_detail'),
    path('alerts/<int:alert_id>/update-status/', views.update_alert_status, name='update_alert_status'),
    path('alerts/<int:alert_id>/assign/', views.assign_alert, name='assign_alert'),
    path('alerts/<int:alert_id>/add-note/', views.add_alert_note, name='add_alert_note'),
    path('alerts/<int:alert_id>/escalate/', views.escalate_to_incident, name='escalate_to_incident'),
    
    # Incidents
    path('incidents/', views.incident_list, name='incident_list'),
    path('incidents/<int:incident_id>/', views.incident_detail, name='incident_detail'),
    path('incidents/<int:incident_id>/update-status/', views.update_incident_status, name='update_incident_status'),
    path('incidents/<int:incident_id>/block-ip/', views.block_incident_ip, name='block_incident_ip'),
    
    # Analytics
    path('analytics/visualize/', views.visualize, name='visualize'),
    
    # Suppressions
    path('suppressions/', views.suppression_list, name='suppression_list'),
    path('suppressions/add/', views.add_suppression_rule, name='add_suppression_rule'),
    path('suppressions/<int:rule_id>/delete/', views.delete_suppression_rule, name='delete_suppression_rule'),
]
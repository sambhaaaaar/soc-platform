from alerts.models import Alert

def soc_context(request):
    """
    Makes core SOC data available to all templates (e.g. for the ticker)
    """
    if request.user.is_authenticated:
        recent_alerts = Alert.objects.filter(severity__in=['critical', 'high']).order_by('-timestamp')[:5]
        return {
            'ticker_alerts': recent_alerts
        }
    return {}

from devices.models import Alert


def unread_alerts(request):
    if not getattr(request, 'user', None) or not request.user.is_authenticated:
        return {'unread_alerts': [], 'unread_alerts_count': 0}

    alerts = Alert.objects.filter(is_read=False)[:5]
    return {
        'unread_alerts': alerts,
        'unread_alerts_count': Alert.objects.filter(is_read=False).count(),
    }

from apscheduler.schedulers.background import BackgroundScheduler
from django_apscheduler.jobstores import DjangoJobStore

scheduler = BackgroundScheduler()
scheduler.add_jobstore(DjangoJobStore(), 'default')


def start():
    from scanner.detector import run_scan
    from devices.models import NetworkSettings

    try:
        settings = NetworkSettings.objects.filter(is_active=True).first()
        interval = settings.scan_interval_minutes if settings else 5
    except Exception:
        interval = 5

    scheduler.add_job(
        run_scan,
        'interval',
        minutes=max(1, interval),
        id='periodic_scan',
        replace_existing=True,
    )
    if not scheduler.running:
        scheduler.start()


def reschedule_periodic_scan():
    from scanner.detector import run_scan
    from devices.models import NetworkSettings

    try:
        settings = NetworkSettings.objects.filter(is_active=True).first()
        interval = settings.scan_interval_minutes if settings else 5
    except Exception:
        interval = 5

    if scheduler.get_job('periodic_scan'):
        scheduler.reschedule_job('periodic_scan', trigger='interval', minutes=max(1, interval))
    else:
        scheduler.add_job(
            run_scan,
            'interval',
            minutes=max(1, interval),
            id='periodic_scan',
            replace_existing=True,
        )

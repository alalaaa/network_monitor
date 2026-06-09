from apscheduler.schedulers.background import BackgroundScheduler
from scanner.detector import run_scan

def start_scheduler():
    scheduler = BackgroundScheduler()
    # Dodajemy zadanie: odpalaj run_scan() co 5 minut
    scheduler.add_job(run_scan, 'interval', minutes=1, id='network_scan_job', replace_existing=True)
    scheduler.start()
    print("APScheduler uruchomiony w tle")
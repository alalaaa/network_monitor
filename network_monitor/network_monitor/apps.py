import threading
from django.apps import AppConfig

class NetworkMonitorConfig(AppConfig):
    name = 'network_monitor'

    def ready(self):
        from network_monitor.scheduler import start
        
        t = threading.Thread(target=start)
        t.daemon = True
        t.start()
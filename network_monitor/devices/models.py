from django.db import models


class Device(models.Model):
    class DeviceType(models.TextChoices):
        UNKNOWN = 'unknown', 'Nieznany'
        LAPTOP = 'laptop', 'Laptop'
        PHONE = 'phone', 'Telefon'
        ROUTER = 'router', 'Router'
        TV = 'tv', 'TV'
        CAMERA = 'camera', 'Kamera'
        IOT = 'iot', 'IoT'
        PRINTER = 'printer', 'Drukarka'
        OTHER = 'other', 'Inne'

    mac_address = models.CharField(max_length=17, unique=True)
    ip_address  = models.GenericIPAddressField(null=True, blank=True)
    hostname    = models.CharField(max_length=255, blank=True)
    vendor      = models.CharField(max_length=255, blank=True)
    label       = models.CharField(max_length=255, blank=True)
    device_type = models.CharField(max_length=20, choices=DeviceType.choices, default=DeviceType.UNKNOWN)
    is_known    = models.BooleanField(default=False)
    is_blacklisted = models.BooleanField(default=False)
    is_online   = models.BooleanField(default=False)
    open_ports  = models.CharField(max_length=255, blank=True)
    port_scan_status = models.CharField(max_length=255, blank=True)
    host_diagnosis = models.CharField(max_length=255, blank=True)
    ports_scanned_at = models.DateTimeField(null=True, blank=True)
    first_seen  = models.DateTimeField(auto_now_add=True)
    last_seen   = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.label or self.hostname or self.mac_address

    class Meta:
        ordering = ['-last_seen']


class DeviceMemory(models.Model):
    mac_address = models.CharField(max_length=17, unique=True)
    label       = models.CharField(max_length=255, blank=True)
    device_type = models.CharField(max_length=20, choices=Device.DeviceType.choices, default=Device.DeviceType.UNKNOWN)
    is_known    = models.BooleanField(default=False)
    is_blacklisted = models.BooleanField(default=False)
    updated_at  = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['mac_address']

    def __str__(self):
        return self.label or self.mac_address


class ScanEvent(models.Model):
    class EventType(models.TextChoices):
        CONNECTED    = 'connected',    'Polaczono'
        DISCONNECTED = 'disconnected', 'Rozlaczono'

    device     = models.ForeignKey(Device, on_delete=models.CASCADE, related_name='events')
    event_type = models.CharField(max_length=20, choices=EventType.choices)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-timestamp']


class Alert(models.Model):
    device     = models.ForeignKey(Device, on_delete=models.CASCADE, related_name='alerts')
    message    = models.TextField()
    is_read    = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']


class PacketEvent(models.Model):
    protocol   = models.CharField(max_length=20)
    source     = models.CharField(max_length=255, blank=True)
    destination = models.CharField(max_length=255, blank=True)
    summary    = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']


class NetworkSnapshot(models.Model):
    network_address = models.CharField(max_length=50)
    devices_total = models.PositiveIntegerField(default=0)
    devices_known = models.PositiveIntegerField(default=0)
    devices_unknown = models.PositiveIntegerField(default=0)
    devices_blacklisted = models.PositiveIntegerField(default=0)
    devices_with_open_ports = models.PositiveIntegerField(default=0)
    devices_without_type = models.PositiveIntegerField(default=0)
    payload = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"Snapshot {self.network_address} ({self.created_at:%Y-%m-%d %H:%M})"


class AlertRuleSettings(models.Model):
    alert_new_device = models.BooleanField(default=True)
    alert_blacklisted_device = models.BooleanField(default=True)
    alert_open_ports = models.BooleanField(default=True)
    alert_ip_change = models.BooleanField(default=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Reguly alertow"
        verbose_name_plural = "Reguly alertow"

    def __str__(self):
        return "Reguly alertow"


class NetworkSettings(models.Model):
    network_address = models.CharField(max_length=50, default='10.142.218.0/24', help_text="Format: IP/Maska (np. 192.168.1.0/24)")
    scan_interval_minutes = models.PositiveIntegerField(default=5)
    port_scan_ports = models.CharField(
        max_length=255,
        default='21,22,23,25,53,80,110,139,143,443,445,5000,5357,62078,3389,8080',
    )
    port_scan_timeout = models.FloatField(default=0.9)
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name = "Ustawienia Sieci"
        verbose_name_plural = "Ustawienia Sieci"

    def __str__(self):
        return f"Konfiguracja: {self.network_address}"

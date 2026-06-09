from django.contrib import admin, messages
from .models import AlertRuleSettings, Device, ScanEvent, Alert, NetworkSettings, NetworkSnapshot
from scanner.detector import run_scan  # Importujemy Twój skaner

@admin.action(description='⚡ URUCHOM RĘCZNY SKAN SIECI ⚡')
def force_network_scan(modeladmin, request, queryset):
    run_scan()
    modeladmin.message_user(request, "Skanowanie ręczne zakończone! Sprawdź listę urządzeń.", messages.SUCCESS)

@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = ('mac_address', 'ip_address', 'hostname', 'vendor', 'device_type', 'is_known', 'last_seen')
    list_filter = ('is_known', 'is_blacklisted', 'device_type')
    search_fields = ('mac_address', 'ip_address', 'hostname', 'label', 'vendor')
    actions = [force_network_scan]

@admin.register(ScanEvent)
class ScanEventAdmin(admin.ModelAdmin):
    list_display = ('device', 'event_type', 'ip_address', 'timestamp')
    list_filter = ('event_type',)

@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ('device', 'message', 'is_read', 'created_at')
    list_filter = ('is_read',)

@admin.register(NetworkSettings)
class NetworkSettingsAdmin(admin.ModelAdmin):
    list_display = ('network_address', 'is_active')
    actions = [force_network_scan]


@admin.register(NetworkSnapshot)
class NetworkSnapshotAdmin(admin.ModelAdmin):
    list_display = ('network_address', 'devices_total', 'devices_unknown', 'devices_blacklisted', 'created_at')
    list_filter = ('network_address',)


@admin.register(AlertRuleSettings)
class AlertRuleSettingsAdmin(admin.ModelAdmin):
    list_display = ('alert_new_device', 'alert_blacklisted_device', 'alert_open_ports', 'alert_ip_change', 'updated_at')

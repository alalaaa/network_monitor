from django.utils import timezone

from devices.models import Alert, AlertRuleSettings, Device, DeviceMemory, NetworkSettings, ScanEvent
from .arp_scanner import scan_network


def run_scan(network=None):
    if network is None:
        active_settings = NetworkSettings.objects.filter(is_active=True).first()
        network = active_settings.network_address if active_settings else '192.168.1.0/24'

    found_macs = set()
    created_count = 0
    updated_count = 0
    rules = AlertRuleSettings.objects.first() or AlertRuleSettings.objects.create()

    try:
        discovered_hosts = scan_network(network)
    except Exception as exc:
        return {
            'ok': False,
            'network': network,
            'found': 0,
            'created': 0,
            'updated': 0,
            'error': str(exc),
        }

    for host in discovered_hosts:
        mac = host['mac']
        found_macs.add(mac)
        memory = DeviceMemory.objects.filter(mac_address=mac).first()

        device, created = Device.objects.get_or_create(
            mac_address=mac,
            defaults={
                'ip_address': host['ip'],
                'hostname': host['hostname'],
                'vendor': host['vendor'],
                'label': memory.label if memory else '',
                'device_type': memory.device_type if memory else Device.DeviceType.UNKNOWN,
                'is_known': memory.is_known if memory else False,
                'is_blacklisted': memory.is_blacklisted if memory else False,
                'is_online': True,
                'host_diagnosis': 'Widoczny w sieci lokalnej przez ARP. Porty sprawdzisz przyciskiem porty.',
            },
        )

        if created:
            ScanEvent.objects.create(
                device=device,
                event_type=ScanEvent.EventType.CONNECTED,
                ip_address=host['ip'],
            )
            if not device.is_known and rules.alert_new_device:
                Alert.objects.create(
                    device=device,
                    message=f"Wykryto nowe, nieznane urzadzenie: {mac} ({host['ip']})",
                )
            if device.is_blacklisted and rules.alert_blacklisted_device:
                Alert.objects.create(
                    device=device,
                    message=f"BLACKLIST: wykryto zablokowane urzadzenie: {mac} ({host['ip']})",
                )
            created_count += 1
        else:
            previous_ip = str(device.ip_address or '')
            device.ip_address = host['ip']
            device.hostname = host['hostname']
            device.vendor = host['vendor']
            was_offline = not device.is_online
            device.is_online = True
            if not device.open_ports and not device.port_scan_status:
                device.host_diagnosis = 'Widoczny w sieci lokalnej przez ARP. Porty sprawdzisz przyciskiem porty.'
            device.last_seen = timezone.now()
            device.save(update_fields=['ip_address', 'hostname', 'vendor', 'is_online', 'host_diagnosis', 'last_seen'])
            if previous_ip and previous_ip != str(host['ip']) and rules.alert_ip_change:
                Alert.objects.create(
                    device=device,
                    message=f"Zmiana IP urzadzenia {device}: {previous_ip} -> {host['ip']}",
                )
            if was_offline:
                ScanEvent.objects.create(
                    device=device,
                    event_type=ScanEvent.EventType.CONNECTED,
                    ip_address=host['ip'],
                )
                if device.is_blacklisted and rules.alert_blacklisted_device:
                    Alert.objects.create(
                        device=device,
                        message=f"BLACKLIST: zablokowane urzadzenie ponownie widoczne: {mac} ({host['ip']})",
                    )
            updated_count += 1

    missing_devices = Device.objects.filter(is_online=True).exclude(mac_address__in=found_macs)
    for device in missing_devices:
        last_event = device.events.first()
        if last_event and last_event.event_type != ScanEvent.EventType.DISCONNECTED:
            ScanEvent.objects.create(
                device=device,
                event_type=ScanEvent.EventType.DISCONNECTED,
                ip_address=device.ip_address,
            )
        device.is_online = False
        device.save(update_fields=['is_online'])

    return {
        'ok': True,
        'network': network,
        'found': len(discovered_hosts),
        'created': created_count,
        'updated': updated_count,
        'error': '',
    }

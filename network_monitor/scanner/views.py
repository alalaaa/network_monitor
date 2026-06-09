import ipaddress
import csv
from datetime import datetime, timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Max, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from devices.models import Alert, AlertRuleSettings, Device, DeviceMemory, NetworkSettings, NetworkSnapshot, PacketEvent, ScanEvent
from scanner.detector import run_scan
from scanner.device_intel import infer_device_type
from scanner.arp_scanner import detect_local_network
from scanner.packet_sniffer import capture_selected_packets
from scanner.pdf_report import build_network_report_pdf, build_snapshot_report_pdf
from scanner.port_scanner import parse_ports, scan_common_ports


def _get_or_create_settings():
    obj = NetworkSettings.objects.filter(is_active=True).first()
    if not obj:
        obj = NetworkSettings.objects.create(network_address=detect_local_network())
    return obj


def _get_or_create_alert_rules():
    return AlertRuleSettings.objects.first() or AlertRuleSettings.objects.create()


@login_required
def dashboard(request):
    net = _get_or_create_settings()
    now = timezone.now()
    day_ago = now - timedelta(days=1)
    week_ago = now - timedelta(days=7)
    chart_days = []
    for days_back in range(6, -1, -1):
        day = timezone.localdate() - timedelta(days=days_back)
        start = timezone.make_aware(datetime.combine(day, datetime.min.time()))
        end = start + timedelta(days=1)
        chart_days.append({
            'label': day.strftime('%d.%m'),
            'events': ScanEvent.objects.filter(timestamp__gte=start, timestamp__lt=end).count(),
            'alerts': Alert.objects.filter(created_at__gte=start, created_at__lt=end).count(),
            'packets': PacketEvent.objects.filter(created_at__gte=start, created_at__lt=end).count(),
        })
    max_chart_value = max(
        [1] + [item['events'] for item in chart_days] + [item['alerts'] for item in chart_days] + [item['packets'] for item in chart_days]
    )
    context = {
        'devices_total': Device.objects.count(),
        'devices_known': Device.objects.filter(is_known=True).count(),
        'devices_unknown': Device.objects.filter(is_known=False).count(),
        'devices_blacklisted': Device.objects.filter(is_blacklisted=True).count(),
        'attention_count': Device.objects.filter(Q(is_known=False) | Q(is_blacklisted=True)).count(),
        'devices_with_ports': Device.objects.exclude(open_ports='').count(),
        'devices_without_labels': Device.objects.filter(label='').count(),
        'events_24h': ScanEvent.objects.filter(timestamp__gte=day_ago).count(),
        'alerts_24h': Alert.objects.filter(created_at__gte=day_ago).count(),
        'packets_24h': PacketEvent.objects.filter(created_at__gte=day_ago).count(),
        'new_devices_7d': Device.objects.filter(first_seen__gte=week_ago).count(),
        'chart_days': chart_days,
        'max_chart_value': max_chart_value,
        'network': net,
        'detected_network': detect_local_network(),
    }
    return render(request, 'scanner/dashboard.html', context)


@login_required
def history(request):
    devices = (
        Device.objects.annotate(
            events_count=Count('events'),
            last_event_at=Max('events__timestamp'),
        )
        .filter(events_count__gt=0)
        .order_by('-last_event_at')[:100]
    )
    return render(request, 'scanner/history.html', {'devices': devices})


def _snapshot_payload():
    return [
        {
            'name': str(device),
            'ip_address': str(device.ip_address or ''),
            'mac_address': device.mac_address,
            'hostname': device.hostname,
            'vendor': device.vendor,
            'device_type': device.get_device_type_display(),
            'is_known': device.is_known,
            'is_blacklisted': device.is_blacklisted,
            'open_ports': device.open_ports,
            'host_diagnosis': device.host_diagnosis,
            'last_seen': timezone.localtime(device.last_seen).strftime('%Y-%m-%d %H:%M:%S'),
        }
        for device in Device.objects.all().order_by('mac_address')
    ]


def _create_network_snapshot():
    net = _get_or_create_settings()
    return NetworkSnapshot.objects.create(
        network_address=net.network_address,
        devices_total=Device.objects.count(),
        devices_known=Device.objects.filter(is_known=True).count(),
        devices_unknown=Device.objects.filter(is_known=False).count(),
        devices_blacklisted=Device.objects.filter(is_blacklisted=True).count(),
        devices_with_open_ports=Device.objects.exclude(open_ports='').count(),
        devices_without_type=Device.objects.filter(device_type=Device.DeviceType.UNKNOWN).count(),
        payload=_snapshot_payload(),
    )


@login_required
def snapshots(request):
    return render(request, 'scanner/snapshots.html', {'snapshots': NetworkSnapshot.objects.all()[:30]})


@login_required
def snapshot_detail(request, pk):
    snapshot = get_object_or_404(NetworkSnapshot, pk=pk)
    previous = NetworkSnapshot.objects.filter(pk__lt=snapshot.pk).order_by('-pk').first()
    return render(
        request,
        'scanner/snapshot_detail.html',
        {
            'snapshot': snapshot,
            'previous_snapshot': previous,
            'snapshot_diff': _compare_snapshots(previous, snapshot) if previous else None,
        },
    )


def _payload_by_mac(snapshot):
    if not snapshot:
        return {}
    return {item.get('mac_address'): item for item in snapshot.payload if item.get('mac_address')}


def _compare_snapshots(previous, current):
    before = _payload_by_mac(previous)
    after = _payload_by_mac(current)
    added = [after[mac] for mac in sorted(set(after) - set(before))]
    removed = [before[mac] for mac in sorted(set(before) - set(after))]
    ip_changed = [
        {
            'name': after[mac].get('name') or before[mac].get('name') or mac,
            'mac_address': mac,
            'old_ip': before[mac].get('ip_address') or '-',
            'new_ip': after[mac].get('ip_address') or '-',
        }
        for mac in sorted(set(before) & set(after))
        if (before[mac].get('ip_address') or '') != (after[mac].get('ip_address') or '')
    ]
    status_changed = [
        {
            'name': after[mac].get('name') or before[mac].get('name') or mac,
            'mac_address': mac,
            'old_status': 'blacklist' if before[mac].get('is_blacklisted') else ('znane' if before[mac].get('is_known') else 'nieznane'),
            'new_status': 'blacklist' if after[mac].get('is_blacklisted') else ('znane' if after[mac].get('is_known') else 'nieznane'),
        }
        for mac in sorted(set(before) & set(after))
        if (before[mac].get('is_known'), before[mac].get('is_blacklisted')) != (after[mac].get('is_known'), after[mac].get('is_blacklisted'))
    ]
    return {
        'added': added,
        'removed': removed,
        'ip_changed': ip_changed,
        'status_changed': status_changed,
        'has_changes': bool(added or removed or ip_changed or status_changed),
    }


@login_required
def device_detail(request, pk):
    device = get_object_or_404(Device, pk=pk)
    return render(
        request,
        'scanner/device_detail.html',
        {
            'device': device,
            'device_types': Device.DeviceType.choices,
            'suggested_type': infer_device_type(device),
            'events': device.events.all()[:50],
            'alerts': device.alerts.all()[:20],
            'packets': PacketEvent.objects.filter(source__contains=str(device.ip_address))[:20] if device.ip_address else [],
        },
    )


@login_required
def alerts_view(request):
    alerts = Alert.objects.filter(is_read=False)
    return render(request, 'scanner/alerts.html', {'alerts': alerts})


@login_required
def network_map(request):
    net = _get_or_create_settings()
    gateway_ip = ''
    try:
        network = ipaddress.ip_network(net.network_address, strict=False)
        gateway_ip = str(next(network.hosts()))
    except (ValueError, StopIteration):
        pass

    return render(
        request,
        'scanner/map.html',
        {
            'devices': Device.objects.all(),
            'network': net,
            'gateway_ip': gateway_ip,
        },
    )


@login_required
def scan_settings(request):
    return render(
        request,
        'scanner/settings.html',
        {'network': _get_or_create_settings(), 'alert_rules': _get_or_create_alert_rules()},
    )


@login_required
def devices_partial(request):
    devices = Device.objects.all()
    query = request.GET.get('q', '').strip()
    status = request.GET.get('status', '').strip()
    ports = request.GET.get('ports', '').strip()
    label = request.GET.get('label', '').strip()
    device_type = request.GET.get('device_type', '').strip()

    if query:
        devices = devices.filter(
            Q(label__icontains=query)
            | Q(hostname__icontains=query)
            | Q(ip_address__icontains=query)
            | Q(mac_address__icontains=query)
            | Q(vendor__icontains=query)
        )
    if status == 'known':
        devices = devices.filter(is_known=True)
    elif status == 'unknown':
        devices = devices.filter(is_known=False)
    elif status == 'blacklisted':
        devices = devices.filter(is_blacklisted=True)
    if ports == 'open':
        devices = devices.exclude(open_ports='')
    elif ports == 'none':
        devices = devices.filter(open_ports='')
    if label == 'missing':
        devices = devices.filter(label='')
    if device_type:
        devices = devices.filter(device_type=device_type)

    return render(request, 'scanner/partials/devices_list.html', {'devices': devices})


@login_required
@require_POST
def manual_scan(request):
    result = run_scan()
    if result['ok']:
        snapshot = _create_network_snapshot()
        messages.success(
            request,
            f"Skan zakonczony: znaleziono {result['found']} urzadzen "
            f"({result['created']} nowych, {result['updated']} zaktualizowanych). "
            f"Zapisano snapshot #{snapshot.pk}.",
        )
    else:
        messages.error(request, f"Skanowanie nie dziala dla {result['network']}: {result['error']}")
    return redirect('dashboard')


@login_required
@require_POST
def network_settings(request):
    net = _get_or_create_settings()
    if 'auto_detect' in request.POST:
        net.network_address = detect_local_network()
        messages.success(request, f"Wykryto i zapisano siec: {net.network_address}")
    elif 'network_address' in request.POST:
        candidate = request.POST['network_address'].strip()
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            messages.error(request, "Niepoprawny zakres sieci. Wpisz np. 192.168.1.0/24.")
            return redirect('dashboard')
        net.network_address = candidate
        messages.success(request, f"Zapisano siec: {net.network_address}")
    net.save()
    return redirect('dashboard')


@login_required
@require_POST
def update_scan_settings(request):
    net = _get_or_create_settings()
    candidate = request.POST.get('network_address', '').strip()
    if candidate:
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            messages.error(request, "Niepoprawny zakres sieci. Wpisz np. 192.168.1.0/24.")
            return redirect('scan_settings')
        net.network_address = candidate

    try:
        net.scan_interval_minutes = max(1, min(1440, int(request.POST.get('scan_interval_minutes', 5))))
    except ValueError:
        messages.error(request, "Interwal skanowania musi byc liczba.")
        return redirect('scan_settings')

    port_values = parse_ports(request.POST.get('port_scan_ports', ''))
    if not port_values:
        messages.error(request, "Lista portow nie moze byc pusta.")
        return redirect('scan_settings')
    net.port_scan_ports = ','.join(str(port) for port in port_values)

    try:
        net.port_scan_timeout = max(0.1, min(10.0, float(request.POST.get('port_scan_timeout', 0.9))))
    except ValueError:
        messages.error(request, "Timeout portow musi byc liczba.")
        return redirect('scan_settings')

    net.save()
    try:
        from network_monitor.scheduler import reschedule_periodic_scan
        reschedule_periodic_scan()
    except Exception:
        pass
    messages.success(request, "Zapisano ustawienia skanowania.")
    return redirect('scan_settings')


@login_required
@require_POST
def update_alert_rules(request):
    rules = _get_or_create_alert_rules()
    rules.alert_new_device = 'alert_new_device' in request.POST
    rules.alert_blacklisted_device = 'alert_blacklisted_device' in request.POST
    rules.alert_open_ports = 'alert_open_ports' in request.POST
    rules.alert_ip_change = 'alert_ip_change' in request.POST
    rules.save()
    messages.success(request, "Zapisano reguly alertow.")
    return redirect('scan_settings')


@login_required
@require_POST
def clear_scan_data(request):
    deleted_devices = Device.objects.count()
    Device.objects.all().delete()
    messages.success(request, f"Wyczyszczono dane skanowania: usunieto {deleted_devices} urzadzen, historie i alerty. Nazwy i ustawienia zostaly zachowane.")
    return redirect('dashboard')


@login_required
@require_POST
def mark_device_known(request, pk):
    device = get_object_or_404(Device, pk=pk)
    device.is_known = True
    device.save()
    DeviceMemory.objects.update_or_create(
        mac_address=device.mac_address,
        defaults={'label': device.label, 'device_type': device.device_type, 'is_known': True, 'is_blacklisted': device.is_blacklisted},
    )
    return render(request, 'scanner/partials/devices_list.html', {'devices': Device.objects.all()})


@login_required
@require_POST
def mark_device_unknown(request, pk):
    device = get_object_or_404(Device, pk=pk)
    device.is_known = False
    device.save()
    DeviceMemory.objects.update_or_create(
        mac_address=device.mac_address,
        defaults={'label': device.label, 'device_type': device.device_type, 'is_known': False, 'is_blacklisted': device.is_blacklisted},
    )
    return render(request, 'scanner/partials/devices_list.html', {'devices': Device.objects.all()})


@login_required
@require_POST
def update_device_label(request, pk):
    device = get_object_or_404(Device, pk=pk)
    device.label = request.POST.get('label', '').strip()[:255]
    device.save(update_fields=['label'])
    DeviceMemory.objects.update_or_create(
        mac_address=device.mac_address,
        defaults={'label': device.label, 'device_type': device.device_type, 'is_known': device.is_known, 'is_blacklisted': device.is_blacklisted},
    )
    return render(request, 'scanner/partials/devices_list.html', {'devices': Device.objects.all()})


@login_required
@require_POST
def update_device_type(request, pk):
    device = get_object_or_404(Device, pk=pk)
    selected_type = request.POST.get('device_type', Device.DeviceType.UNKNOWN)
    valid_values = {value for value, _label in Device.DeviceType.choices}
    if selected_type not in valid_values:
        messages.error(request, "Niepoprawny typ urzadzenia.")
        return redirect('device_detail', pk=device.pk)

    device.device_type = selected_type
    device.save(update_fields=['device_type'])
    DeviceMemory.objects.update_or_create(
        mac_address=device.mac_address,
        defaults={
            'label': device.label,
            'device_type': device.device_type,
            'is_known': device.is_known,
            'is_blacklisted': device.is_blacklisted,
        },
    )
    messages.success(request, f"Zapisano typ urzadzenia: {device.get_device_type_display()}.")
    return redirect('device_detail', pk=device.pk)


@login_required
@require_POST
def apply_suggested_device_type(request, pk):
    device = get_object_or_404(Device, pk=pk)
    suggested_type = infer_device_type(device)
    if suggested_type == Device.DeviceType.UNKNOWN:
        messages.error(request, "Nie mam wystarczajacych danych, zeby dobrac typ automatycznie.")
        return redirect('device_detail', pk=device.pk)

    device.device_type = suggested_type
    device.save(update_fields=['device_type'])
    DeviceMemory.objects.update_or_create(
        mac_address=device.mac_address,
        defaults={
            'label': device.label,
            'device_type': device.device_type,
            'is_known': device.is_known,
            'is_blacklisted': device.is_blacklisted,
        },
    )
    messages.success(request, f"Zapisano sugerowany typ: {device.get_device_type_display()}.")
    return redirect('device_detail', pk=device.pk)


@login_required
@require_POST
def toggle_device_blacklist(request, pk):
    device = get_object_or_404(Device, pk=pk)
    device.is_blacklisted = not device.is_blacklisted
    device.save(update_fields=['is_blacklisted'])
    DeviceMemory.objects.update_or_create(
        mac_address=device.mac_address,
        defaults={
            'label': device.label,
            'device_type': device.device_type,
            'is_known': device.is_known,
            'is_blacklisted': device.is_blacklisted,
        },
    )
    if device.is_blacklisted:
        messages.success(request, f"Dodano do blacklist: {device}.")
    else:
        messages.success(request, f"Usunieto z blacklist: {device}.")
    return redirect('dashboard')


@login_required
@require_POST
def scan_device_ports(request, pk):
    device = get_object_or_404(Device, pk=pk)
    if not device.ip_address:
        messages.error(request, "To urzadzenie nie ma aktualnego adresu IP.")
        return redirect('dashboard')

    settings = _get_or_create_settings()
    result = scan_common_ports(
        device.ip_address,
        ports=parse_ports(settings.port_scan_ports),
        timeout=settings.port_scan_timeout,
    )
    open_ports = result['open_ports']
    device.open_ports = ', '.join(f"{item['port']} {item['service']}" for item in open_ports)
    device.port_scan_status = result['status']
    if open_ports:
        device.host_diagnosis = f"Host widoczny, wykryto otwarte porty TCP: {len(open_ports)}."
    else:
        device.host_diagnosis = "Host widoczny, ale typowe porty sa zamkniete albo filtrowane. Mozliwy firewall, telefon albo brak uslug TCP."
    device.ports_scanned_at = timezone.now()
    device.save(update_fields=['open_ports', 'port_scan_status', 'host_diagnosis', 'ports_scanned_at'])

    if open_ports:
        if _get_or_create_alert_rules().alert_open_ports:
            Alert.objects.create(
                device=device,
                message=f"Otwarte porty dla {device}: {device.open_ports}",
            )
        messages.success(request, f"Skan portow: znaleziono {len(open_ports)} otwartych portow dla {device}.")
    else:
        messages.success(request, f"Skan portow dla {device}: {result['status']}")

    return redirect('dashboard')


@login_required
def export_report(request):
    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = 'attachment; filename=\"network_report.csv\"'
    response.write('\ufeff')

    writer = csv.writer(response, delimiter=';')
    writer.writerow(['Raport Network Monitor'])
    writer.writerow(['Wygenerowano', timezone.localtime().strftime('%Y-%m-%d %H:%M:%S')])
    writer.writerow([])

    writer.writerow(['Urzadzenia'])
    writer.writerow(['Nazwa', 'Typ', 'Znane', 'Blacklist', 'IP', 'MAC', 'Producent', 'Diagnoza', 'Otwarte porty', 'Pierwszy raz', 'Ostatnio'])
    for device in Device.objects.all():
        writer.writerow([
            str(device),
            device.get_device_type_display(),
            'tak' if device.is_known else 'nie',
            'tak' if device.is_blacklisted else 'nie',
            device.ip_address or '',
            device.mac_address,
            device.vendor,
            device.host_diagnosis,
            device.open_ports,
            timezone.localtime(device.first_seen).strftime('%Y-%m-%d %H:%M:%S'),
            timezone.localtime(device.last_seen).strftime('%Y-%m-%d %H:%M:%S'),
        ])

    writer.writerow([])
    writer.writerow(['Alerty nieprzeczytane'])
    writer.writerow(['Czas', 'Urzadzenie', 'Wiadomosc'])
    for alert in Alert.objects.filter(is_read=False):
        writer.writerow([
            timezone.localtime(alert.created_at).strftime('%Y-%m-%d %H:%M:%S'),
            str(alert.device),
            alert.message,
        ])

    writer.writerow([])
    writer.writerow(['Ostatnie pakiety'])
    writer.writerow(['Czas', 'Typ', 'Zrodlo', 'Cel', 'Opis'])
    for packet in PacketEvent.objects.all()[:100]:
        writer.writerow([
            timezone.localtime(packet.created_at).strftime('%Y-%m-%d %H:%M:%S'),
            packet.protocol,
            packet.source,
            packet.destination,
            packet.summary,
        ])

    return response


def _report_context():
    net = _get_or_create_settings()
    devices = list(Device.objects.all())
    devices_unknown = Device.objects.filter(is_known=False).count()
    devices_blacklisted = Device.objects.filter(is_blacklisted=True).count()
    devices_without_type = Device.objects.filter(device_type=Device.DeviceType.UNKNOWN).count()
    devices_with_ports = Device.objects.exclude(open_ports='').count()
    recommendations = []

    if devices_unknown:
        recommendations.append(f"Sprawdz {devices_unknown} nieznanych urzadzen i oznacz je jako znane albo blacklist.")
    if devices_blacklisted:
        recommendations.append(f"Zweryfikuj {devices_blacklisted} urzadzen na blacklist, jesli ponownie pojawily sie w sieci.")
    if devices_without_type:
        recommendations.append(f"Uzupelnij typ dla {devices_without_type} urzadzen, zeby raport byl czytelniejszy.")
    if not devices_with_ports:
        recommendations.append("Uruchom skan portow dla najwazniejszych urzadzen, zeby uzupelnic diagnoze uslug.")
    if not recommendations:
        recommendations.append("Siec jest dobrze opisana. Warto zapisac snapshot po kazdej wiekszej zmianie.")

    risk = "niski"
    if devices_blacklisted or devices_unknown >= 3:
        risk = "wysoki"
    elif devices_unknown or devices_with_ports:
        risk = "sredni"

    summary = (
        f"Poziom ryzyka: {risk}. W sieci zapisano {len(devices)} urzadzen, "
        f"w tym {devices_unknown} nieznanych i {devices_blacklisted} na blacklist. "
        f"Urzadzenia z otwartymi portami: {devices_with_ports}."
    )

    return {
        'network_address': net.network_address,
        'devices': devices,
        'devices_total': len(devices),
        'devices_known': Device.objects.filter(is_known=True).count(),
        'devices_unknown': devices_unknown,
        'devices_blacklisted': devices_blacklisted,
        'devices_with_ports': devices_with_ports,
        'summary': summary,
        'recommendations': recommendations,
        'alerts': list(Alert.objects.filter(is_read=False)[:20]),
    }


@login_required
def export_report_pdf(request):
    pdf_bytes = build_network_report_pdf(_report_context())
    response = HttpResponse(pdf_bytes, content_type='application/pdf')
    response['Content-Disposition'] = 'attachment; filename="network_report.pdf"'
    return response


@login_required
def export_snapshot_pdf(request, pk):
    snapshot = get_object_or_404(NetworkSnapshot, pk=pk)
    previous = NetworkSnapshot.objects.filter(pk__lt=snapshot.pk).order_by('-pk').first()
    diff = _compare_snapshots(previous, snapshot) if previous else None
    pdf_bytes = build_snapshot_report_pdf(snapshot, diff)
    response = HttpResponse(pdf_bytes, content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="network_snapshot_{snapshot.pk}.pdf"'
    return response


@login_required
@require_POST
def create_snapshot(request):
    snapshot = _create_network_snapshot()
    messages.success(request, f"Zapisano snapshot sieci #{snapshot.pk}.")
    return redirect('snapshots')


@login_required
def packets_view(request):
    return render(request, 'scanner/packets.html', {'packets': PacketEvent.objects.all()[:100]})


@login_required
@require_POST
def capture_packets(request):
    result = capture_selected_packets(timeout=8, limit=80)
    if result['ok']:
        messages.success(request, f"Pakiety: zapisano {result['saved']} zdarzen z {result['seen']} pasujacych pakietow.")
    else:
        messages.error(request, f"Nie udalo sie przechwycic pakietow: {result['error']}")
    return redirect('packets')


@login_required
@require_POST
def clear_packets(request):
    deleted_count = PacketEvent.objects.count()
    PacketEvent.objects.all().delete()
    messages.success(request, f"Wyczyszczono pakiety: {deleted_count}.")
    return redirect('packets')


@login_required
@require_POST
def mark_alert_read(request, pk):
    alert = get_object_or_404(Alert, pk=pk)
    alert.is_read = True
    alert.save()
    if getattr(request, 'htmx', False):
        return render(
            request,
            'scanner/partials/alerts_popup.html',
            {
                'unread_alerts': Alert.objects.filter(is_read=False)[:5],
                'unread_alerts_count': Alert.objects.filter(is_read=False).count(),
            },
        )
    return render(request, 'scanner/partials/alerts_list.html', {'alerts': Alert.objects.filter(is_read=False)})

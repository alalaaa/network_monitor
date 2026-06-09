from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from devices.models import Alert, AlertRuleSettings, Device, DeviceMemory, NetworkSettings, NetworkSnapshot, PacketEvent, ScanEvent
from scanner.detector import run_scan
from scanner.port_scanner import parse_ports


class NetworkMonitorTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_superuser(
            username='admin',
            email='admin@example.com',
            password='pass',
        )
        self.client.force_login(self.user)
        self.settings = NetworkSettings.objects.create(
            network_address='192.168.1.0/24',
            scan_interval_minutes=5,
            port_scan_ports='22,80,443',
            port_scan_timeout=0.9,
            is_active=True,
        )

    def create_device(self, **overrides):
        data = {
            'mac_address': 'aa:bb:cc:dd:ee:ff',
            'ip_address': '192.168.1.10',
            'hostname': 'host-one',
            'vendor': 'Vendor',
            'label': 'Laptop',
            'device_type': Device.DeviceType.LAPTOP,
            'is_known': True,
        }
        data.update(overrides)
        return Device.objects.create(**data)

    def test_parse_ports_ignores_invalid_duplicates_and_out_of_range(self):
        self.assertEqual(parse_ports('22, 80, abc, 22, 0, 70000,443'), [22, 80, 443])

    @patch('scanner.detector.scan_network')
    def test_scan_restores_label_and_known_status_from_device_memory(self, scan_network):
        DeviceMemory.objects.create(
            mac_address='aa:bb:cc:dd:ee:ff',
            label='Zapamietany laptop',
            device_type=Device.DeviceType.LAPTOP,
            is_known=True,
            is_blacklisted=True,
        )
        scan_network.return_value = [{
            'ip': '192.168.1.25',
            'mac': 'aa:bb:cc:dd:ee:ff',
            'hostname': 'fresh-host',
            'vendor': 'FreshVendor',
        }]

        result = run_scan('192.168.1.0/24')
        device = Device.objects.get(mac_address='aa:bb:cc:dd:ee:ff')

        self.assertTrue(result['ok'])
        self.assertEqual(device.label, 'Zapamietany laptop')
        self.assertEqual(device.device_type, Device.DeviceType.LAPTOP)
        self.assertTrue(device.is_known)
        self.assertTrue(device.is_blacklisted)
        self.assertIn('ARP', device.host_diagnosis)
        self.assertEqual(Alert.objects.count(), 1)
        self.assertIn('BLACKLIST', Alert.objects.first().message)

    def test_clear_scan_data_preserves_device_memory(self):
        device = self.create_device()
        DeviceMemory.objects.create(
            mac_address=device.mac_address,
            label='Pamiec',
            is_known=True,
        )
        ScanEvent.objects.create(device=device, event_type=ScanEvent.EventType.CONNECTED, ip_address=device.ip_address)
        Alert.objects.create(device=device, message='Alert')

        response = self.client.post(reverse('clear_scan_data'))

        self.assertEqual(response.status_code, 302)
        self.assertEqual(Device.objects.count(), 0)
        self.assertEqual(ScanEvent.objects.count(), 0)
        self.assertEqual(Alert.objects.count(), 0)
        self.assertEqual(DeviceMemory.objects.count(), 1)

    def test_devices_partial_filters_by_query_status_ports_and_missing_label(self):
        self.create_device(label='Laptop Alicji', is_known=True, open_ports='80 HTTP')
        Device.objects.create(
            mac_address='11:22:33:44:55:66',
            ip_address='192.168.1.20',
            hostname='phone',
            vendor='PhoneVendor',
            label='',
            is_known=False,
            open_ports='',
        )

        response = self.client.get(reverse('devices_partial'), {'q': 'alicji', 'status': 'known', 'ports': 'open'})
        body = response.content.decode()
        self.assertContains(response, 'Laptop Alicji')
        self.assertNotIn('phone', body)

        response = self.client.get(reverse('devices_partial'), {'status': 'unknown', 'ports': 'none', 'label': 'missing'})
        body = response.content.decode()
        self.assertContains(response, 'phone')
        self.assertNotIn('Laptop Alicji', body)

        response = self.client.get(reverse('devices_partial'), {'device_type': Device.DeviceType.LAPTOP})
        self.assertContains(response, 'Laptop Alicji')

    @patch('network_monitor.scheduler.reschedule_periodic_scan')
    def test_update_scan_settings_saves_normalized_values(self, reschedule):
        response = self.client.post(reverse('update_scan_settings'), {
            'network_address': '10.0.0.0/24',
            'scan_interval_minutes': '10',
            'port_scan_ports': '22,80,80,abc,443',
            'port_scan_timeout': '1.5',
        })
        self.settings.refresh_from_db()

        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.settings.network_address, '10.0.0.0/24')
        self.assertEqual(self.settings.scan_interval_minutes, 10)
        self.assertEqual(self.settings.port_scan_ports, '22,80,443')
        self.assertEqual(self.settings.port_scan_timeout, 1.5)
        reschedule.assert_called_once()

    @patch('scanner.views.scan_common_ports')
    def test_scan_device_ports_uses_settings_and_stores_result(self, scan_common_ports):
        device = self.create_device()
        self.settings.port_scan_ports = '22,80'
        self.settings.port_scan_timeout = 1.2
        self.settings.save()
        scan_common_ports.return_value = {
            'open_ports': [{'port': 22, 'service': 'SSH'}],
            'checked': 2,
            'closed_or_filtered': 1,
            'errors': 0,
            'status': 'Otwarte: 1 z 2 sprawdzonych portow.',
        }

        response = self.client.post(reverse('scan_device_ports', args=[device.pk]))
        device.refresh_from_db()

        self.assertEqual(response.status_code, 302)
        scan_common_ports.assert_called_once_with(device.ip_address, ports=[22, 80], timeout=1.2)
        self.assertEqual(device.open_ports, '22 SSH')
        self.assertEqual(device.port_scan_status, 'Otwarte: 1 z 2 sprawdzonych portow.')
        self.assertIn('otwarte porty', device.host_diagnosis)
        self.assertEqual(Alert.objects.count(), 1)

    def test_update_alert_rules_saves_flags(self):
        response = self.client.post(reverse('update_alert_rules'), {
            'alert_new_device': 'on',
            'alert_ip_change': 'on',
        })
        rules = AlertRuleSettings.objects.get()

        self.assertEqual(response.status_code, 302)
        self.assertTrue(rules.alert_new_device)
        self.assertFalse(rules.alert_blacklisted_device)
        self.assertFalse(rules.alert_open_ports)
        self.assertTrue(rules.alert_ip_change)

    def test_history_groups_by_device_not_every_event_row(self):
        device = self.create_device()
        ScanEvent.objects.create(device=device, event_type=ScanEvent.EventType.CONNECTED, ip_address=device.ip_address)
        ScanEvent.objects.create(device=device, event_type=ScanEvent.EventType.DISCONNECTED, ip_address=device.ip_address)

        response = self.client.get(reverse('history'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context['devices']), 1)
        self.assertEqual(response.context['devices'][0].events_count, 2)

    def test_export_report_contains_devices_alerts_and_packets(self):
        device = self.create_device(open_ports='80 HTTP')
        Alert.objects.create(device=device, message='Nowe urzadzenie')
        PacketEvent.objects.create(
            protocol='DNS',
            source='192.168.1.10',
            destination='192.168.1.1',
            summary='example.com',
        )

        response = self.client.get(reverse('export_report'))
        body = response.content.decode('utf-8-sig')

        self.assertEqual(response.status_code, 200)
        self.assertIn('network_report.csv', response['Content-Disposition'])
        self.assertIn('Laptop', body)
        self.assertIn('Typ', body)
        self.assertIn('80 HTTP', body)
        self.assertIn('Nowe urzadzenie', body)
        self.assertIn('example.com', body)

    def test_export_report_pdf_returns_pdf_file(self):
        self.create_device(open_ports='80 HTTP')

        response = self.client.get(reverse('export_report_pdf'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/pdf')
        self.assertIn('network_report.pdf', response['Content-Disposition'])
        self.assertTrue(response.content.startswith(b'%PDF-1.4'))

    def test_toggle_blacklist_persists_to_device_memory(self):
        device = self.create_device()

        response = self.client.post(reverse('toggle_device_blacklist', args=[device.pk]))
        device.refresh_from_db()
        memory = DeviceMemory.objects.get(mac_address=device.mac_address)

        self.assertEqual(response.status_code, 302)
        self.assertTrue(device.is_blacklisted)
        self.assertTrue(memory.is_blacklisted)
        self.assertEqual(memory.device_type, Device.DeviceType.LAPTOP)

    def test_update_device_type_persists_to_device_memory(self):
        device = self.create_device(device_type=Device.DeviceType.UNKNOWN)

        response = self.client.post(reverse('update_device_type', args=[device.pk]), {
            'device_type': Device.DeviceType.PHONE,
        })
        device.refresh_from_db()
        memory = DeviceMemory.objects.get(mac_address=device.mac_address)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(device.device_type, Device.DeviceType.PHONE)
        self.assertEqual(memory.device_type, Device.DeviceType.PHONE)

    def test_device_detail_contains_classification(self):
        device = self.create_device(device_type=Device.DeviceType.UNKNOWN, hostname='android-phone')

        response = self.client.get(reverse('device_detail', args=[device.pk]))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Klasyfikacja')
        self.assertContains(response, 'Ustaw sugerowany typ')

    def test_create_snapshot_stores_current_network_state(self):
        device = self.create_device(open_ports='80 HTTP')

        response = self.client.post(reverse('create_snapshot'))
        snapshot = NetworkSnapshot.objects.get()

        self.assertEqual(response.status_code, 302)
        self.assertEqual(snapshot.devices_total, 1)
        self.assertEqual(snapshot.devices_known, 1)
        self.assertEqual(snapshot.devices_with_open_ports, 1)
        self.assertEqual(snapshot.payload[0]['mac_address'], device.mac_address)

    def test_snapshot_detail_compares_with_previous_snapshot(self):
        first = NetworkSnapshot.objects.create(
            network_address='192.168.1.0/24',
            devices_total=1,
            devices_known=1,
            payload=[{'name': 'Laptop', 'mac_address': 'aa', 'ip_address': '192.168.1.10', 'is_known': True, 'is_blacklisted': False}],
        )
        second = NetworkSnapshot.objects.create(
            network_address='192.168.1.0/24',
            devices_total=2,
            devices_known=1,
            devices_unknown=1,
            payload=[
                {'name': 'Laptop', 'mac_address': 'aa', 'ip_address': '192.168.1.20', 'is_known': True, 'is_blacklisted': False},
                {'name': 'Phone', 'mac_address': 'bb', 'ip_address': '192.168.1.30', 'is_known': False, 'is_blacklisted': False},
            ],
        )

        response = self.client.get(reverse('snapshot_detail', args=[second.pk]))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['previous_snapshot'], first)
        self.assertEqual(len(response.context['snapshot_diff']['added']), 1)
        self.assertEqual(len(response.context['snapshot_diff']['ip_changed']), 1)

    def test_export_snapshot_pdf_returns_pdf_file(self):
        snapshot = NetworkSnapshot.objects.create(
            network_address='192.168.1.0/24',
            devices_total=1,
            payload=[{'name': 'Laptop', 'mac_address': 'aa', 'ip_address': '192.168.1.10', 'is_known': True, 'is_blacklisted': False}],
        )

        response = self.client.get(reverse('export_snapshot_pdf', args=[snapshot.pk]))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/pdf')
        self.assertIn('network_snapshot_', response['Content-Disposition'])
        self.assertTrue(response.content.startswith(b'%PDF-1.4'))

    def test_dashboard_contains_chart_data(self):
        device = self.create_device()
        ScanEvent.objects.create(device=device, event_type=ScanEvent.EventType.CONNECTED, ip_address=device.ip_address)
        Alert.objects.create(device=device, message='Alert')
        PacketEvent.objects.create(protocol='DNS', source='a', destination='b', summary='c')

        response = self.client.get(reverse('dashboard'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context['chart_days']), 7)
        self.assertGreaterEqual(response.context['max_chart_value'], 1)

    @patch('scanner.views.capture_selected_packets')
    def test_capture_packets_view_reports_success(self, capture_selected_packets):
        capture_selected_packets.return_value = {
            'ok': True,
            'seen': 3,
            'saved': 2,
            'error': '',
        }

        response = self.client.post(reverse('capture_packets'))

        self.assertEqual(response.status_code, 302)
        capture_selected_packets.assert_called_once_with(timeout=8, limit=80)

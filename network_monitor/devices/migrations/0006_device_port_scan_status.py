from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('devices', '0005_device_open_ports_device_ports_scanned_at'),
    ]

    operations = [
        migrations.AddField(
            model_name='device',
            name='port_scan_status',
            field=models.CharField(blank=True, max_length=255),
        ),
    ]

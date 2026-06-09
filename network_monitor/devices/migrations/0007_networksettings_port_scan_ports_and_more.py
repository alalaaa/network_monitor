from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('devices', '0006_device_port_scan_status'),
    ]

    operations = [
        migrations.AddField(
            model_name='networksettings',
            name='port_scan_ports',
            field=models.CharField(default='21,22,23,25,53,80,110,139,143,443,445,5000,5357,62078,3389,8080', max_length=255),
        ),
        migrations.AddField(
            model_name='networksettings',
            name='port_scan_timeout',
            field=models.FloatField(default=0.9),
        ),
        migrations.AddField(
            model_name='networksettings',
            name='scan_interval_minutes',
            field=models.PositiveIntegerField(default=5),
        ),
    ]

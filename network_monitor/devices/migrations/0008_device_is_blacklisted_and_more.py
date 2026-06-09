from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('devices', '0007_networksettings_port_scan_ports_and_more'),
    ]

    operations = [
        migrations.AddField(
            model_name='device',
            name='is_blacklisted',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='devicememory',
            name='is_blacklisted',
            field=models.BooleanField(default=False),
        ),
    ]

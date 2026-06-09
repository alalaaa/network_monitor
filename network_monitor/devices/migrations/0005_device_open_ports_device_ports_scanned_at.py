from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('devices', '0004_devicememory_packetevent'),
    ]

    operations = [
        migrations.AddField(
            model_name='device',
            name='open_ports',
            field=models.CharField(blank=True, max_length=255),
        ),
        migrations.AddField(
            model_name='device',
            name='ports_scanned_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]

from django.db import migrations, models


def copy_device_memory(apps, schema_editor):
    Device = apps.get_model('devices', 'Device')
    DeviceMemory = apps.get_model('devices', 'DeviceMemory')
    for device in Device.objects.all():
        if device.label or device.is_known:
            DeviceMemory.objects.update_or_create(
                mac_address=device.mac_address,
                defaults={
                    'label': device.label,
                    'is_known': device.is_known,
                },
            )


class Migration(migrations.Migration):

    dependencies = [
        ('devices', '0003_device_is_online'),
    ]

    operations = [
        migrations.CreateModel(
            name='DeviceMemory',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('mac_address', models.CharField(max_length=17, unique=True)),
                ('label', models.CharField(blank=True, max_length=255)),
                ('is_known', models.BooleanField(default=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={
                'ordering': ['mac_address'],
            },
        ),
        migrations.CreateModel(
            name='PacketEvent',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('protocol', models.CharField(max_length=20)),
                ('source', models.CharField(blank=True, max_length=255)),
                ('destination', models.CharField(blank=True, max_length=255)),
                ('summary', models.CharField(blank=True, max_length=500)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'ordering': ['-created_at'],
            },
        ),
        migrations.RunPython(copy_device_memory, migrations.RunPython.noop),
    ]

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('devices', '0009_device_host_diagnosis'),
    ]

    operations = [
        migrations.AlterField(
            model_name='scanevent',
            name='event_type',
            field=models.CharField(
                choices=[('connected', 'Polaczono'), ('disconnected', 'Rozlaczono')],
                max_length=20,
            ),
        ),
    ]

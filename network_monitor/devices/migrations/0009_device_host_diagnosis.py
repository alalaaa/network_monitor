from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('devices', '0008_device_is_blacklisted_and_more'),
    ]

    operations = [
        migrations.AddField(
            model_name='device',
            name='host_diagnosis',
            field=models.CharField(blank=True, max_length=255),
        ),
    ]

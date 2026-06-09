from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('devices', '0002_networksettings'),
    ]

    operations = [
        migrations.AddField(
            model_name='device',
            name='is_online',
            field=models.BooleanField(default=False),
        ),
    ]

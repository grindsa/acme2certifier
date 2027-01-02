# Generated manually for multi-CAhandler order persistence

from django.db import migrations, models

from acme2certifier.django_app.migration_operations import AddFieldIfMissing


class Migration(migrations.Migration):

    dependencies = [
        ("acme_srv", "0004_challenge_challenge_message_id"),
    ]

    operations = [
        AddFieldIfMissing(
            model_name="order",
            name="cahandler",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
    ]

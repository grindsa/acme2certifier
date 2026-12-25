# Generated manually for email-reply-00 Message-ID persistence

from django.db import migrations, models

from acme2certifier.django_app.migration_operations import AddFieldIfMissing


class Migration(migrations.Migration):

    dependencies = [
        ("acme_srv", "0003_nonce_nonce_unique"),
    ]

    operations = [
        AddFieldIfMissing(
            model_name="challenge",
            name="challenge_message_id",
            field=models.CharField(blank=True, max_length=255),
        ),
    ]

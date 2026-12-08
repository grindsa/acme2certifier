# dns-persist-01: bind validation domain R on first accepted challenge POST

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("acme_srv", "0007_alter_account_id_alter_authorization_id_and_more"),
    ]

    operations = [
        migrations.AddField(
            model_name="challenge",
            name="persist_domain_r",
            field=models.CharField(blank=True, max_length=253, null=True),
        ),
    ]

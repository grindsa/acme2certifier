# -*- coding: utf-8 -*-
"""Custom migration operations for databases with a non-package history."""

# pylint: disable=W0212

from typing import Any

from django.db import migrations


class AddFieldIfMissing(migrations.AddField):
    """AddField that leaves an already existing column untouched.

    Up to 0.46.5 the Docker images generated migrations in volume/migrations,
    so older volumes got the column from a migration recorded under a different
    name. A second AddField makes SQLite rebuild the table from the migration
    state, resetting every stored value to the field default; other backends
    reject it as a duplicate column.
    """

    def _column_exists(self, schema_editor: Any, model: Any) -> bool:
        """Return True when the model's table already has this field's column."""
        connection = schema_editor.connection
        with connection.cursor() as cursor:
            columns = connection.introspection.get_table_description(
                cursor, model._meta.db_table
            )
        column = model._meta.get_field(self.name).column
        return column in [info.name for info in columns]

    def database_forwards(
        self,
        app_label: str,
        schema_editor: Any,
        from_state: Any,
        to_state: Any,
    ) -> None:
        """Run the DDL only if the column is absent; the state always changes."""
        to_model = to_state.apps.get_model(app_label, self.model_name)
        if self.allow_migrate_model(
            schema_editor.connection.alias, to_model
        ) and self._column_exists(schema_editor, to_model):
            return
        super().database_forwards(app_label, schema_editor, from_state, to_state)

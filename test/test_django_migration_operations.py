#!/usr/bin/python
# -*- coding: utf-8 -*-
"""pytest for django_app migration operations."""

from __future__ import annotations

from typing import Any, Iterator, List, Optional, Sequence, Tuple

import django
import pytest
from django.conf import settings


def _bootstrap_django() -> None:
    """Configure an in-memory sqlite Django unless settings exist already."""
    if settings.configured:
        return
    settings.configure(
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "acme2certifier.django_app.apps.AcmeSrvConfig",
        ],
        DATABASES={
            "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
        },
        USE_TZ=True,
        SECRET_KEY="test-django-migration-operations",
        DEFAULT_AUTO_FIELD="django.db.models.AutoField",
        TIME_ZONE="UTC",
    )
    django.setup()


_bootstrap_django()

from django.db import connection, migrations, models  # noqa: E402
from django.db.migrations.state import ProjectState  # noqa: E402

from acme2certifier.django_app.migration_operations import (  # noqa: E402
    AddFieldIfMissing,
)

APP_LABEL = "a2c_migration_operations"
TABLE = f"{APP_LABEL}_order"


def _cahandler_field() -> models.CharField:
    """Return a fresh field as defined in migration 0005_order_cahandler."""
    return models.CharField(blank=True, default="", max_length=64)


def _apply(operation: Any, from_state: ProjectState) -> ProjectState:
    """Run an operation against state and database, return the new state."""
    to_state = from_state.clone()
    operation.state_forwards(APP_LABEL, to_state)
    with connection.schema_editor() as schema_editor:
        operation.database_forwards(APP_LABEL, schema_editor, from_state, to_state)
    return to_state


def _execute(sql: str) -> Optional[List[Tuple[Any, ...]]]:
    """Run SQL and return rows when the statement produces a result set."""
    with connection.cursor() as cursor:
        cursor.execute(sql)
        if cursor.description:
            return list(cursor.fetchall())
        return None


def _columns() -> List[str]:
    """Return column names of the temporary order table."""
    with connection.cursor() as cursor:
        return [
            info.name
            for info in connection.introspection.get_table_description(cursor, TABLE)
        ]


@pytest.fixture
def order_state() -> Iterator[ProjectState]:
    """Create the table in the shape the package migrations expect."""
    operation = migrations.CreateModel(
        "Order",
        [
            ("id", models.AutoField(primary_key=True)),
            ("name", models.CharField(max_length=15)),
        ],
    )
    state = _apply(operation, ProjectState())
    try:
        yield state
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f"DROP TABLE IF EXISTS {TABLE}")


def test_001_column_missing(order_state: ProjectState) -> None:
    """A table without the column gets it, existing rows get the default."""
    _execute(f"INSERT INTO {TABLE} (name) VALUES ('order1')")
    state = _apply(
        AddFieldIfMissing(
            model_name="order", name="cahandler", field=_cahandler_field()
        ),
        order_state,
    )
    assert ["id", "name", "cahandler"] == _columns()
    assert [("order1", "")] == _execute(f"SELECT name, cahandler FROM {TABLE}")
    assert "cahandler" in state.models[APP_LABEL, "order"].fields


def test_002_column_exists(order_state: ProjectState) -> None:
    """Values survive if another migration created the column before."""
    # a generated volume migration: column in the database, not in order_state
    _apply(
        migrations.AddField(
            model_name="order", name="cahandler", field=_cahandler_field()
        ),
        order_state,
    )
    _execute(f"INSERT INTO {TABLE} (name, cahandler) VALUES ('order1', 'internal')")
    state = _apply(
        AddFieldIfMissing(
            model_name="order", name="cahandler", field=_cahandler_field()
        ),
        order_state,
    )
    assert ["id", "name", "cahandler"] == _columns()
    assert [("order1", "internal")] == _execute(
        f"SELECT name, cahandler FROM {TABLE}"
    )
    assert "cahandler" in state.models[APP_LABEL, "order"].fields


def test_003_column_exists_table_rebuild(order_state: ProjectState) -> None:
    """A table rebuild by a later migration carries the kept column over."""
    _apply(
        migrations.AddField(
            model_name="order", name="cahandler", field=_cahandler_field()
        ),
        order_state,
    )
    _execute(f"INSERT INTO {TABLE} (name, cahandler) VALUES ('order1', 'internal')")
    state = _apply(
        AddFieldIfMissing(
            model_name="order", name="cahandler", field=_cahandler_field()
        ),
        order_state,
    )
    # same kind of change as 0006_alter_account_id_alter_authorization_id_and_more
    _apply(
        migrations.AlterField(
            model_name="order",
            name="id",
            field=models.BigAutoField(primary_key=True),
        ),
        state,
    )
    assert [("order1", "internal")] == _execute(
        f"SELECT name, cahandler FROM {TABLE}"
    )


def test_004_package_migrations() -> None:
    """0004 and 0005 add their column through AddFieldIfMissing."""
    from django.db.migrations.loader import MigrationLoader

    loader = MigrationLoader(None, ignore_no_migrations=True)
    names: Sequence[str] = (
        "0004_challenge_challenge_message_id",
        "0005_order_cahandler",
    )
    for name in names:
        (operation,) = loader.disk_migrations["acme_srv", name].operations
        assert isinstance(operation, AddFieldIfMissing)

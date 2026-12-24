"""Alembic environment. Migrations are run programmatically by app.migrate with an open connection."""
from alembic import context

from app import models  # noqa: F401  (register tables)
from app.db import Base

connection = context.config.attributes.get("connection")
if connection is None:
    raise RuntimeError("Run migrations through app.migrate.upgrade(engine)")

context.configure(connection=connection, target_metadata=Base.metadata, compare_type=False)
with context.begin_transaction():
    context.run_migrations()

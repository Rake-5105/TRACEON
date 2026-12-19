"""Initial schema baseline; future domain tables belong to later phases."""

from collections.abc import Sequence

revision: str = "0001_phase01_baseline"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Alembic's own version table is the only schema object needed in Phase 01.
    pass


def downgrade() -> None:
    # Do not drop Alembic's version table or unrelated application objects.
    pass

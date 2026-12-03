"""
©AngelaMos | 2026
add_mitre_techniques_to_threat_events.py

Alembic migration: add mitre_techniques JSON column to threat_events

Adds a nullable JSON column mitre_techniques to the threat_events table.
Each row stores a list of MITRE ATT&CK technique dicts populated at event
creation time by core/detection/mitre.get_mitre_techniques.

Revision ID: a1b2c3d4e5f6
Revises: 65c8ac60f6f6
Create Date: 2026-11-06
"""

from alembic import op
import sqlalchemy as sa

# ---------------------------------------------------------------------------
# Revision identifiers
# ---------------------------------------------------------------------------

revision: str = "a1b2c3d4e5f6"
down_revision: str = "65c8ac60f6f6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """
    Add mitre_techniques JSON column to threat_events.
    """
    op.add_column(
        "threat_events",
        sa.Column(
            "mitre_techniques",
            sa.JSON(),
            nullable=True,
        ),
    )


def downgrade() -> None:
    """
    Drop mitre_techniques column from threat_events.
    """
    op.drop_column("threat_events", "mitre_techniques")

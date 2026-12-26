"""Migration 0064: strict switches follow the global default SSH profile."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

_VERSIONS = (
    Path(__file__).resolve().parent.parent / "netmapper" / "alembic" / "versions"
)


def _load(filename: str, name: str):
    spec = importlib.util.spec_from_file_location(name, _VERSIONS / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _mig_0062():
    return _load("20261226_010000_0062_switch_ssh_profile.py", "mig_0062_for_0064")


def _mig_0064():
    return _load("20261226_040000_0064_ssh_profile_default.py", "mig_0064")


def _profiles(conn) -> list:
    return list(
        conn.execute(sa.text("SELECT ssh_profile FROM switches ORDER BY id")).scalars()
    )


class TestMigration0064:
    def test_revision_chain(self):
        mod = _mig_0064()
        assert mod.revision == "0064_ssh_profile_default"
        assert len(mod.revision) <= 32
        assert mod.down_revision == "0063_firmware_versions"
        heads = {
            _load(path.name, f"chain_{path.stem}").revision
            for path in _VERSIONS.glob("*.py")
        }
        assert mod.down_revision in heads

    def test_upgrade_and_downgrade(self):
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "CREATE TABLE switches (id INTEGER PRIMARY KEY, "
                    "name VARCHAR NOT NULL, ip_address VARCHAR NOT NULL)"
                )
            )
            for idx in range(3):
                conn.execute(
                    sa.text(
                        "INSERT INTO switches (name, ip_address) "
                        f"VALUES ('sw{idx}', '10.0.0.{idx + 1}')"
                    )
                )
            with Operations.context(MigrationContext.configure(conn)):
                _mig_0062().upgrade()
            conn.execute(
                sa.text("UPDATE switches SET ssh_profile = 'compat' WHERE id = 2")
            )
            conn.execute(
                sa.text("UPDATE switches SET ssh_profile = 'telnet' WHERE id = 3")
            )

            with Operations.context(MigrationContext.configure(conn)):
                _mig_0064().upgrade()
            # strict -> default; compat and telnet keep their value.
            assert _profiles(conn) == ["default", "compat", "telnet"]
            conn.execute(
                sa.text(
                    "INSERT INTO switches (name, ip_address) VALUES ('new', '10.0.0.9')"
                )
            )
            assert _profiles(conn)[-1] == "default"
            conn.execute(
                sa.text("UPDATE switches SET ssh_profile = 'legacy' WHERE id = 2")
            )

            with Operations.context(MigrationContext.configure(conn)):
                _mig_0064().downgrade()
            # default -> strict, legacy -> compat (0062 has no legacy).
            assert _profiles(conn) == ["strict", "compat", "telnet", "strict"]
            conn.execute(
                sa.text(
                    "INSERT INTO switches (name, ip_address) VALUES ('old', '10.0.0.8')"
                )
            )
            assert _profiles(conn)[-1] == "strict"

"""Settings for running SOCify from a checkout (python run.py, the workers, Codespaces).

A checkout keeps its generated session and credential keys in instance/codespaces.env; production never reads that
file and must provide its keys explicitly.
"""

import os
import secrets
import tempfile
from contextlib import suppress
from pathlib import Path


def prepare(destination: Path = Path("instance/codespaces.env")) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.exists():
        values = {
            "SOCIFY_SECRET_KEY": secrets.token_urlsafe(48),
            "SOCIFY_CREDENTIAL_KEY": secrets.token_urlsafe(48),
        }
        # Publish a complete private file without replacing another startup's keys.
        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent, delete=False) as pending:
                temporary = Path(pending.name)
                pending.write("".join(f"{key}={value}\n" for key, value in values.items()))
                pending.flush()
                os.fsync(pending.fileno())
            with suppress(FileExistsError):
                os.link(temporary, destination)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return destination


def load_environment(root: Path) -> None:
    if os.environ.get("SOCIFY_ENV", "development").strip().lower() == "production":
        raise RuntimeError("Production requires explicitly provisioned environment and encryption keys")
    destination = prepare(root / "instance" / "codespaces.env")
    saved = dict(line.split("=", 1) for line in destination.read_text().splitlines() if "=" in line)
    for key in ("SOCIFY_SECRET_KEY", "SOCIFY_CREDENTIAL_KEY"):
        if not os.environ.get(key):
            value = saved.get(key)
            if not value or len(value) < 32:
                raise RuntimeError(f"{key} is missing or invalid in {destination}; preserve existing encryption keys when repairing it")
            os.environ[key] = value
    os.environ.setdefault("SOCIFY_ENV", "development")
    legacy_database = root / "socify.db"
    os.environ.setdefault("SOCIFY_DATABASE", str(legacy_database if legacy_database.exists() else root / "instance" / "socify.db"))
    os.environ.setdefault("SOCIFY_PORT", "5000")


def is_production() -> bool:
    """Whether SOCIFY_ENV names production, read as socify.config reads it (case and surrounding spaces ignored)."""
    return os.environ.get("SOCIFY_ENV", "development").strip().lower() == "production"


def load_checkout_environment(root: Path) -> None:
    """For an operator command run from a checkout: the keys and database path the checkout's server uses
    (instance/codespaces.env), so the command reads and writes the same database with the same keys. Production
    provides its own settings and reads nothing here."""
    if not is_production():
        load_environment(root)

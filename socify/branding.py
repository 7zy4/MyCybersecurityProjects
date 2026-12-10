"""Report branding per team: the name, accent colour, header and footer lines and logo that a team's reports carry.

An MSSP serves each client under the client's own identity: branding belongs to the client team, set by its manager
(or provider staff acting there as manager). The logo is a PNG of at most 200 KiB and 1200 x 600 pixels, checked by
its signature and header before it is stored; reports embed it as data so the isolated renderer needs no file access.
"""

import base64
import re
import sqlite3
import struct
from typing import Any

from flask import Blueprint, jsonify, request

from .api_contract import answers, form, request_body, text, upload
from .audit import record_audit
from .db import get_db, transaction
from .report_brand import MAX_LOGO, png_logo
from .security import actor_id, current_user, error_response, login_required, workspace_id
from .timeutils import iso_now
from .validation import BIDI_CONTROL_CHARS

branding_api = Blueprint("branding", __name__)

MANAGER_ROLES = {"soc_manager", "admin"}
ACCENT = re.compile(r"#[0-9a-fA-F]{6}")
CONTROL = re.compile(rf"[\x00-\x1f\x7f{BIDI_CONTROL_CHARS}]")

SCHEMA = """
CREATE TABLE IF NOT EXISTS workspace_branding (
    workspace_id INTEGER PRIMARY KEY REFERENCES workspaces(id),
    display_name TEXT,
    accent TEXT CHECK (accent IS NULL OR length(accent) = 7),
    header TEXT,
    footer TEXT,
    logo BLOB,
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL
)
"""


def migrate(connection: sqlite3.Connection) -> None:
    connection.execute(SCHEMA)


def brand_for(workspace: int) -> dict[str, Any] | None:
    """The branding a team's reports carry, with the logo as a data URL, or None when the team set none."""
    row = get_db().execute("SELECT * FROM workspace_branding WHERE workspace_id = ?", (workspace,)).fetchone()
    if row is None:
        return None
    return {
        "display_name": row["display_name"],
        "accent": row["accent"],
        "header": row["header"],
        "footer": row["footer"],
        "logo": "data:image/png;base64," + base64.b64encode(row["logo"]).decode() if row["logo"] else None,
    }


def _manager() -> bool:
    return (current_user() or {}).get("role") in MANAGER_ROLES


def _text(value: Any, limit: int) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value.strip()) > limit:
        raise ValueError("text too long")
    return CONTROL.sub("", value).strip() or None


def _view() -> dict[str, Any]:
    brand = brand_for(workspace_id()) or {}
    return {key: brand.get(key) for key in ("display_name", "accent", "header", "footer", "logo")} | {"can_manage": _manager()}


@branding_api.get("/api/team/branding")
@answers(200)
@login_required
def branding_view():
    return jsonify(_view())


@branding_api.put("/api/team/branding")
@answers(200, 403, 422)
@login_required
@request_body(
    {
        "display_name": text(80, nullable=True, description="Shown on report covers; empty or null clears it"),
        "accent": text(pattern="^(#[0-9a-fA-F]{6})?$", nullable=True, description="#RRGGBB; empty or null clears it"),
        "header": text(200, nullable=True),
        "footer": text(200, nullable=True),
    },
    description="Every field left out or empty is cleared",
)
def branding_update():
    if not _manager():
        return error_response("PERMISSION_DENIED", "هوية التقارير لمدير الأمن السيبراني", 403)
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict):
            raise ValueError("not an object")
        # An empty accent clears it; anything else must be a colour (0, false or a list is refused, not taken as empty).
        accent = data.get("accent")
        accent = None if accent == "" else accent
        if accent is not None and not (isinstance(accent, str) and ACCENT.fullmatch(accent)):
            raise ValueError("accent")
        values = (_text(data.get("display_name"), 80), accent.lower() if accent else None, _text(data.get("header"), 200), _text(data.get("footer"), 200))
    except ValueError:
        return error_response("INVALID_BRANDING", "الاسم حتى 80 محرفًا، واللون بصيغة #RRGGBB، والترويسة والتذييل حتى 200 محرف", 422)
    with transaction():
        get_db().execute(
            "INSERT INTO workspace_branding(workspace_id, display_name, accent, header, footer, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(workspace_id) DO UPDATE SET display_name = excluded.display_name, accent = excluded.accent, header = excluded.header, "
            "footer = excluded.footer, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            (workspace_id(), *values, actor_id(), iso_now()),
        )
        record_audit(get_db(), "update", "report_branding", workspace_id(), details={"display_name": values[0], "accent": values[1]})
    return jsonify(_view())


@branding_api.post("/api/team/branding/logo")
@answers(200, 403, 422)
@login_required
@request_body(form({"file": upload("A PNG of at most 200 KiB, 1200 by 600 pixels at most")}, required=("file",)))
def logo_upload():
    if not _manager():
        return error_response("PERMISSION_DENIED", "هوية التقارير لمدير الأمن السيبراني", 403)
    upload = request.files.get("file")
    try:
        content = png_logo(upload.stream.read(MAX_LOGO + 1) if upload else b"")
    except (ValueError, struct.error):
        return error_response("INVALID_LOGO", "الشعار ملف PNG حتى 200 KiB، عرضه حتى 1200 بكسل وارتفاعه حتى 600 بكسل", 422)
    with transaction():
        get_db().execute(
            "INSERT INTO workspace_branding(workspace_id, logo, updated_by, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(workspace_id) DO UPDATE SET logo = excluded.logo, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            (workspace_id(), content, actor_id(), iso_now()),
        )
        record_audit(get_db(), "upload", "report_branding_logo", workspace_id(), details={"bytes": len(content)})
    return jsonify(_view())


@branding_api.delete("/api/team/branding/logo")
@answers(200, 403)
@login_required
def logo_remove():
    if not _manager():
        return error_response("PERMISSION_DENIED", "هوية التقارير لمدير الأمن السيبراني", 403)
    with transaction():
        get_db().execute(
            "UPDATE workspace_branding SET logo = NULL, updated_by = ?, updated_at = ? WHERE workspace_id = ?", (actor_id(), iso_now(), workspace_id())
        )
        record_audit(get_db(), "delete", "report_branding_logo", workspace_id())
    return jsonify(_view())

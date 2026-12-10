"""Roles read as their Saudi Cybersecurity Workforce Framework (SCyWF 1.5:2026) job titles everywhere: one table in
socify/roles.py, mirrored by the interface (static/autopsy.js) and its English catalogue, used by the reports."""

import json
import re
from pathlib import Path

from socify.roles import ACTIVE_ROLES, BY_SLUG, ROLES, TEAM_ROLES, title
from socify.security import ROLE_PERMISSIONS

ROOT = Path(__file__).resolve().parents[2]
# Verified against the framework's job role tables (NCA, SCyWF 1.5:2026, English main document tables 4 to 6) and
# the Arabic edition. Pinned here so a title or code is never changed by accident. The l1_analyst title is the
# official PD-D-001 title with the product's own level added; the other eight are the framework's as written.
OFFICIAL = {
    "soc_manager": ("LWD-L-002", "مدير الأمن السيبراني", "Cybersecurity Manager"),
    "admin": ("PD-D-002", "أخصائي البنية التحتية للأمن السيبراني", "Cybersecurity Infrastructure Specialist"),
    "l1_analyst": ("PD-D-001", "محلل دفاع الأمن السيبراني من المستوى الأول", "L1 Cybersecurity Defense Analyst"),
    "analyst": ("PD-D-001", "محلل دفاع الأمن السيبراني", "Cybersecurity Defense Analyst"),
    "l2_responder": ("PD-IR-001", "أخصائي استجابة للحوادث السيبرانية", "Cybersecurity Incident Responder"),
    "investigator": ("PD-IR-002", "أخصائي التحليل الجنائي الرقمي", "Digital Forensics Specialist"),
    "reviewer": ("GRCL-GRC-002", "أخصائي الالتزام في الأمن السيبراني", "Cybersecurity Compliance Officer"),
    "auditor": ("GRCL-GRC-005", "مدقق الأمن السيبراني", "Cybersecurity Auditor"),
    "instructor": ("LWD-WD-003", "مدرب الأمن السيبراني", "Cybersecurity Instructor"),
}
# Labels the platform used before the alignment; none may come back in authored copy.
LEGACY = ("محلل L1", "مستجيب L2", "مسؤول المنصة", "مدير الفريق", "مدير مركز العمليات", "Team manager", "SOC manager", "Platform administrator")


def _catalogue() -> dict[str, str]:
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    return json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]


def test_every_role_has_its_official_code_and_titles():
    assert {role.slug: (role.scywf_code, role.title_ar, role.title_en) for role in ROLES} == OFFICIAL
    assert set(BY_SLUG) == set(ROLE_PERMISSIONS), "every role that holds permissions has a title, and only those"
    for role in ROLES:
        assert re.fullmatch(r"[A-Z]{2,4}-[A-Z]{1,3}-[0-9]{3}", role.scywf_code), role
        assert role.title_ar.strip() and role.title_en.strip() and not re.search(r"[A-Za-z_]", role.title_ar), role
    assert len({role.title_ar for role in ROLES}) == len(ROLES) and len({role.title_en for role in ROLES}) == len(ROLES)
    assert set(BY_SLUG) - {"instructor"} == ACTIVE_ROLES and ACTIVE_ROLES - {"admin"} == TEAM_ROLES
    assert title("l2_responder") == "أخصائي استجابة للحوادث السيبرانية" and title("l2_responder", "en") == "Cybersecurity Incident Responder"


def test_the_interface_mirrors_the_role_table_and_translates_every_title():
    script = (ROOT / "static" / "autopsy.js").read_text(encoding="utf-8")
    mirrored = json.JSONDecoder().raw_decode(script.split("const socifyRoles = ", 1)[1])[0]
    assert mirrored == {role.slug: {"code": role.scywf_code, "title": role.title_ar} for role in ROLES}
    catalogue = _catalogue()
    for role in ROLES:
        assert catalogue.get(role.title_ar) == role.title_en, role.slug


def test_reports_name_roles_levels_and_step_roles_by_their_titles():
    from socify.autopsy_report_render import ENUM_LABELS

    for role in ROLES:
        assert ENUM_LABELS[role.slug] == role.title_ar
    levels = {"l1": "l1_analyst", "l2": "l2_responder", "investigation": "investigator", "management": "soc_manager", "manager": "soc_manager"}
    for level, slug in levels.items():
        assert ENUM_LABELS[level] == BY_SLUG[slug].title_ar
    for key in ("owner", "previous_shift", "monitoring"):
        assert ENUM_LABELS[key] and not re.search(r"[A-Za-z_]", ENUM_LABELS[key])


def test_no_retired_role_label_is_left_in_authored_copy():
    found = []
    paths = [*ROOT.glob("socify/**/*.py"), *ROOT.glob("static/*.js"), *ROOT.glob("templates/**/*.html"), *ROOT.glob("scripts/*.py")]
    for path in paths:
        text = path.read_text(encoding="utf-8")
        found += [f"{path.relative_to(ROOT)}: {label}" for label in LEGACY if label in text]
    assert not found, found

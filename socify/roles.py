"""Roles: the internal slug every check and API uses, and the job title people see.

The slugs are stable: they are stored in ``users.role`` and ``workspace_memberships.role``, sent in API payloads and
checked by ``socify.security.ROLE_PERMISSIONS``, so no database, token or integration changes when a title does. The
titles follow the Saudi Cybersecurity Workforce Framework (SCyWF 1.5:2026, National Cybersecurity Authority): each
role carries the framework's job role ID and its official Arabic and English title. IDs come from the framework's
job role tables (English main document, tables 4 to 6), Arabic titles from the Arabic edition. One title is not the
framework's as written: ``l1_analyst`` shares ``PD-D-001`` with ``analyst``, and its title is that official title
with the product's own level added ("L1", «من المستوى الأول»), so the two roles read differently.

``static/autopsy.js`` (``socifyRoles``) and ``static/localization.js`` mirror this table for the interface;
``tests/unit/test_role_catalog.py`` keeps the three identical.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Role:
    slug: str
    scywf_code: str
    title_ar: str
    title_en: str
    # False for a role kept only so old accounts still resolve: never offered for invitations, assignment or grants.
    active: bool = True


ROLES: tuple[Role, ...] = (
    Role("soc_manager", "LWD-L-002", "مدير الأمن السيبراني", "Cybersecurity Manager"),
    Role("admin", "PD-D-002", "أخصائي البنية التحتية للأمن السيبراني", "Cybersecurity Infrastructure Specialist"),
    Role("l1_analyst", "PD-D-001", "محلل دفاع الأمن السيبراني من المستوى الأول", "L1 Cybersecurity Defense Analyst"),
    Role("analyst", "PD-D-001", "محلل دفاع الأمن السيبراني", "Cybersecurity Defense Analyst"),
    Role("l2_responder", "PD-IR-001", "أخصائي استجابة للحوادث السيبرانية", "Cybersecurity Incident Responder"),
    Role("investigator", "PD-IR-002", "أخصائي التحليل الجنائي الرقمي", "Digital Forensics Specialist"),
    Role("reviewer", "GRCL-GRC-002", "أخصائي الالتزام في الأمن السيبراني", "Cybersecurity Compliance Officer"),
    Role("auditor", "GRCL-GRC-005", "مدقق الأمن السيبراني", "Cybersecurity Auditor"),
    Role("instructor", "LWD-WD-003", "مدرب الأمن السيبراني", "Cybersecurity Instructor", active=False),
)
BY_SLUG = {role.slug: role for role in ROLES}
# Roles an account may be given: through the administration API every active role, on the team page every active role
# a team manager may hand out (so the team administrator role is granted through the administration API only).
ACTIVE_ROLES = frozenset(role.slug for role in ROLES if role.active)
TEAM_ROLES = ACTIVE_ROLES - {"admin"}


def title(slug: str, language: str = "ar") -> str:
    """The role's job title in ``language`` (``ar`` or ``en``); an unknown slug is returned as it is."""
    role = BY_SLUG.get(slug)
    if role is None:
        return slug
    return role.title_en if language == "en" else role.title_ar


def catalog() -> list[dict[str, object]]:
    """Every role with its framework code and titles, for the interface and the administration page."""
    return [{"slug": role.slug, "scywf_code": role.scywf_code, "title_ar": role.title_ar, "title_en": role.title_en, "active": role.active} for role in ROLES]

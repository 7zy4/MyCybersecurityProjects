"""Every ATT&CK technique SOCify's own tables name is one the bundled catalogue holds. An identifier the catalogue no
longer has is dropped where the tables are read (a built-in rule seeded with no technique, a playbook that never matches
it, a suggestion that never appears), with nothing to say so."""

import json

from socify.builtin_rules import BUILTIN_RULES
from socify.compliance import TECHNIQUE_CONTROLS
from socify.playbook_pack import PLAYBOOKS
from socify.schema import ATTACK_CATALOG_PATH
from socify.triage_knowledge import COUNTERS, LOLBINS

CATALOGUE = {item["technique_id"] for item in json.loads(ATTACK_CATALOG_PATH.read_text(encoding="utf-8"))["techniques"]}


def test_every_technique_the_built_in_tables_name_is_in_the_bundled_catalogue():
    named = {
        "built-in rules": {technique for rule in BUILTIN_RULES for technique in rule["dsl"].get("mitre_ids", [])},
        "playbook pack": {technique for playbook in PLAYBOOKS for technique in playbook["match"]["techniques"]},
        "compliance suggestions": set(TECHNIQUE_CONTROLS),
        "tools and their techniques": {technique for techniques, _ in LOLBINS.values() for technique in techniques},
        "counter-measures": set(COUNTERS),
    }
    assert all(named.values())
    assert {table: sorted(ids - CATALOGUE) for table, ids in named.items() if ids - CATALOGUE} == {}


def test_the_log_clearing_rule_names_clear_windows_event_logs():
    rule = next(item for item in BUILTIN_RULES if item["name"] == "[SOCify] Security Audit Log Cleared")
    assert rule["dsl"]["mitre_ids"] == ["T1685.005"]

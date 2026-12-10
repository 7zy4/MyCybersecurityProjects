"""Every user-facing server error reads in English in the English interface, and no Arabic message carries a raw field
name or internal key. The sweep reads the source, so a new error_response() is checked without being listed.

The interface reads a refusal through its message's own entry first and falls back to the code's sentence only for a
message the catalogue does not know (static/interface-language.js), so every message the server can send needs its own
entry: a code's sentence names the class of refusal, never the reason."""

import ast
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ARABIC = re.compile(r"[؀-ۿ]")
SCRIPT = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
CATALOG = json.JSONDecoder().raw_decode(SCRIPT.split("const english = ", 1)[1])[0]
ERROR_CODES = set(re.findall(r"\b([A-Z][A-Z0-9_]+):", SCRIPT.split("const errors = {", 1)[1].split("\n  };", 1)[0]))


def _trees() -> list[tuple[Path, ast.Module]]:
    return [(path, ast.parse(path.read_text(encoding="utf-8"))) for path in sorted((ROOT / "socify").rglob("*.py"))]


def _constants(tree: ast.Module) -> dict[str, str]:
    """A module's string constants (``NAME = "..."`` at its top level)."""
    return {
        target.id: node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        for target in node.targets
        if isinstance(target, ast.Name)
    }


def _sentence_tables(tree: ast.Module) -> dict[str, list[str]]:
    """A module's top-level dicts whose every value is a string (``NAME = {"key": "...", ...}``): name -> the values."""
    return {
        target.id: [value.value for value in node.value.values if isinstance(value, ast.Constant)]
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Dict)
        and node.value.values
        and all(isinstance(value, ast.Constant) and isinstance(value.value, str) for value in node.value.values)
        for target in node.targets
        if isinstance(target, ast.Name)
    }


def _read_message(message: ast.expr, constants: dict[str, str], tables: dict[str, list[str]]) -> list[ast.expr]:
    """A module's own sentence named by a constant, or looked up in a table of its sentences, read as written."""
    if isinstance(message, ast.Name) and message.id in constants:
        return [ast.Constant(constants[message.id])]
    if isinstance(message, ast.Subscript) and isinstance(message.value, ast.Name) and message.value.id in tables:
        return [ast.Constant(text) for text in tables[message.value.id]]
    return [message]


def _returned_texts(trees: list[tuple[Path, ast.Module]]) -> dict[str, set[str]]:
    """Function name -> the strings it can return (literals and its module's constants), following ``return other(...)``
    to the texts ``other`` returns: socify.security.password_error answers with its own sentences and with
    socify.password_policy.guessable's."""
    texts: dict[str, set[str]] = {}
    calls: dict[str, set[str]] = {}
    for _, tree in trees:
        constants = _constants(tree)
        for function in ast.walk(tree):
            if not isinstance(function, ast.FunctionDef):
                continue
            for node in ast.walk(function):
                if not isinstance(node, ast.Return) or node.value is None:
                    continue
                values = [node.value.body, node.value.orelse] if isinstance(node.value, ast.IfExp) else [node.value]
                for value in values:
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        texts.setdefault(function.name, set()).add(value.value)
                    elif isinstance(value, ast.Name) and value.id in constants:
                        texts.setdefault(function.name, set()).add(constants[value.id])
                    elif isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                        calls.setdefault(function.name, set()).add(value.func.id)
    changed = True
    while changed:
        changed = False
        for name, callees in calls.items():
            for callee in callees:
                added = texts.get(callee, set()) - texts.get(name, set())
                if added:
                    texts.setdefault(name, set()).update(added)
                    changed = True
    return texts


def _messages() -> dict[tuple[str, str], str]:
    """(code, Arabic message) -> where: literal messages, module-level message constants, public_error_message()
    fallbacks, each side of ``a or b``, and a local name holding what a project function returns (``problem =
    password_error(...)``), as error_response() and the re-authentication helpers send them."""
    found: dict[tuple[str, str], str] = {}
    trees = _trees()
    returned = _returned_texts(trees)
    for path, tree in trees:
        constants = _constants(tree)
        # Each node's innermost function, and in each function the names assigned from a call to a project function.
        owner: dict[ast.AST, ast.FunctionDef] = {}
        held: dict[ast.FunctionDef, dict[str, set[str]]] = {}
        for function in ast.walk(tree):
            if isinstance(function, ast.FunctionDef):
                for inner in ast.walk(function):
                    owner[inner] = function
                held[function] = {
                    target.id: returned[assign.value.func.id]
                    for assign in ast.walk(function)
                    if isinstance(assign, ast.Assign)
                    and isinstance(assign.value, ast.Call)
                    and isinstance(assign.value.func, ast.Name)
                    and assign.value.func.id in returned
                    for target in assign.targets
                    if isinstance(target, ast.Name)
                }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", None))
            args = node.args[1:] if name == "_reauthentication_failed" else node.args
            if name == "step_up_refusal" and len(node.args) == 3:
                # The shared password re-check answers REAUTHENTICATION_REQUIRED with the caller's message.
                args = [ast.Constant("REAUTHENTICATION_REQUIRED"), node.args[2]]
            elif name not in {"error_response", "_reauthentication_failed"} or len(args) < 2 or not isinstance(args[0], ast.Constant):
                continue
            local = held.get(owner.get(node), {})  # type: ignore[arg-type]
            texts: list[object] = []
            for message in args[1].values if isinstance(args[1], ast.BoolOp) else [args[1]]:
                if isinstance(message, ast.Constant):
                    texts.append(message.value)
                elif isinstance(message, ast.Name):
                    texts += [constants[message.id]] if message.id in constants else sorted(local.get(message.id, ()))
                elif (
                    isinstance(message, ast.Call)
                    and getattr(message.func, "id", None) == "public_error_message"
                    and len(message.args) > 1
                    and isinstance(message.args[1], ast.Constant)
                ):
                    texts.append(message.args[1].value)
            for text in texts:
                if isinstance(text, str) and ARABIC.search(text):
                    found.setdefault((args[0].value, text), f"{path.relative_to(ROOT)}:{node.lineno}")
    return found


def _validation_messages() -> dict[str, str]:
    """Arabic message -> where, for every ValidationError("...") the server raises: public_error_message() sends the
    error's own message, not the fallback written beside it, and the egress worker stores it as a delivery's reason."""
    found: dict[str, str] = {}
    for path, tree in _trees():
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and getattr(node.func, "id", getattr(node.func, "attr", None)) == "ValidationError"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and ARABIC.search(node.args[0].value)
            ):
                found.setdefault(node.args[0].value, f"{path.relative_to(ROOT)}:{node.lineno}")
    return found


def test_every_server_error_has_an_english_reading():
    messages = _messages()
    assert len(messages) > 400
    missing = [f"{where} {code}: {text}" for (code, text), where in sorted(messages.items(), key=lambda item: item[1]) if text not in CATALOG]
    assert missing == [], "\n".join(missing)
    assert not [text for (_, text) in messages if text in CATALOG and ARABIC.search(CATALOG[text])]
    # The sweep reads the reasons the password rule gives through a local name (socify.auth sends password_error()).
    assert {"كلمة المرور شائعة أو سهلة التخمين", "يجب ألا تقل كلمة المرور عن 12 محرفًا دون احتساب المسافات"} <= {
        text for code, text in messages if code == "WEAK_PASSWORD"
    }
    assert "كلمة المرور الحالية مطلوبة" in {text for code, text in messages if code == "INVALID_PASSWORD_CHANGE"}


def test_every_validation_error_the_server_raises_has_an_english_reading():
    messages = _validation_messages()
    assert len(messages) > 300
    missing = [f"{where}: {text}" for text, where in sorted(messages.items(), key=lambda item: item[1]) if text not in CATALOG]
    assert missing == [], "\n".join(missing)
    assert not [text for text in messages if ARABIC.search(CATALOG[text])]


# The modules a file import, a source's batch and a source pull pass through. What they refuse reaches the screen as a
# request's error or as a rejected row in the import's status, so each message is one fixed Arabic sentence with its
# English entry: a number, a field name or a line number written into it makes a text no entry can match. The line
# travels beside the message instead (socify.validation.ValidationError.row).
IMPORT_MODULES = ("ingestion", "events", "timeutils", "telemetry", "snort", "packet_ingestion", "sources", "outbound", "autopsy_pipeline")


# The case forms' module: what it refuses reaches the case page as the request's error, the same way.
CASE_MODULES = ("cases",)


def _import_messages(modules: tuple[str, ...] = IMPORT_MODULES) -> list[tuple[str, ast.expr]]:
    """(where, message expression) for every message an import module can send or store: a ValidationError's (or a
    LineFormatError's) message, a public_error_message() fallback, a failed job's reason, a rejected row's parse error
    and a text written into ingestion_errors."""
    found: list[tuple[str, ast.expr]] = []
    for name in modules:
        path = ROOT / "socify" / f"{name}.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        constants, tables = _constants(tree), _sentence_tables(tree)
        for node in ast.walk(tree):
            where = f"{path.relative_to(ROOT)}:{getattr(node, 'lineno', 0)}"
            if isinstance(node, ast.Call):
                called = getattr(node.func, "id", getattr(node.func, "attr", None))
                if called in {"ValidationError", "LineFormatError"} and node.args:
                    found += [(where, message) for message in _read_message(node.args[0], constants, tables)]
                elif called in {"public_error_message", "_mark_job_failed"} and len(node.args) > 1:
                    found += [(where, message) for message in _read_message(node.args[1], constants, tables)]
                elif (
                    called == "execute"
                    and len(node.args) > 1
                    and isinstance(node.args[0], ast.Constant)
                    and "INSERT INTO ingestion_errors" in str(node.args[0].value)
                    and isinstance(node.args[1], ast.Tuple)
                ):
                    found += [
                        (where, item)
                        for item in node.args[1].elts
                        if isinstance(item, ast.JoinedStr) or isinstance(item, ast.Constant) and isinstance(item.value, str)
                    ]
            elif isinstance(node, ast.Dict):
                found += [
                    (where, value) for key, value in zip(node.keys, node.values, strict=True) if isinstance(key, ast.Constant) and key.value == "__parse_error"
                ]
    return found


@pytest.mark.parametrize("modules", [IMPORT_MODULES, CASE_MODULES], ids=["import", "case forms"])
def test_every_message_an_import_can_show_is_a_fixed_arabic_sentence_with_an_english_reading(modules):
    messages = _import_messages(modules)
    assert len(messages) > (100 if modules == IMPORT_MODULES else 3)
    # Passed on as it was written elsewhere (a name, an attribute, another call's answer) or a sentence as written; never
    # assembled here from values.
    assembled = [
        f"{where}: {ast.unparse(message)}"
        for where, message in messages
        if not isinstance(message, (ast.Constant, ast.Name, ast.Attribute, ast.Subscript, ast.Call))
        or isinstance(message, ast.Call)
        and getattr(message.func, "attr", None) in {"format", "join"}
    ]
    assert assembled == [], "Messages built from values; keep the value beside the message:\n" + "\n".join(assembled)
    literals = [(where, message.value) for where, message in messages if isinstance(message, ast.Constant)]
    english = [f"{where}: {text}" for where, text in literals if not ARABIC.search(text)]
    assert english == [], "Messages the Arabic interface would show in English:\n" + "\n".join(english)
    missing = [f"{where}: {text}" for where, text in literals if text not in CATALOG]
    assert missing == [], "Messages without an English entry in static/localization.js:\n" + "\n".join(missing)


def test_a_refusal_reads_through_its_message_before_its_code():
    """A code covers several reasons (the password rule, an invitation request); its sentence stands in only for a message
    the catalogue does not know, so the English reader gets the same reason as the Arabic one."""
    loader = (ROOT / "static" / "interface-language.js").read_text(encoding="utf-8")
    assert "return english[message] ?? errors[code] ?? `Request could not be completed" in loader
    sentences = dict(re.findall(r"\b([A-Z][A-Z0-9_]+):\s*\n?\s*\"((?:\\.|[^\"\\])*)\"", SCRIPT.split("const errors = {", 1)[1].split("\n  };", 1)[0]))
    # Each code's sentence is true for every message sent under it: no length range the rule does not have, a wrong
    # code as well as a wrong password, and an integration's automatic case rules as well as its type and name.
    assert "128" not in sentences["WEAK_PASSWORD"] and "72 bytes" in sentences["WEAK_PASSWORD"]
    assert sentences["REAUTHENTICATION_FAILED"] == "Verification failed. Check your current password and, where asked, your code, then try again."
    assert "automatic case rules" in sentences["INVALID_INTEGRATION"]


def test_the_errors_named_in_review_resolve_in_english():
    messages = _messages()
    by_code: dict[str, set[str]] = {}
    for code, text in messages:
        by_code.setdefault(code, set()).add(text)
    for code in (
        "REAUTHENTICATION_REQUIRED",
        "HANDOFF_REQUIRED",
        "TOKEN_NOT_FOUND",
        "INTAKE_ALERT_NOT_FOUND",
        "CONTAINMENT_RETRY_FORBIDDEN",
        "MFA_ALREADY_ENABLED",
    ):
        assert by_code.get(code), code
        assert all(text in CATALOG for text in by_code[code]), code
    assert {"LOGIN_RATE_LIMITED", "TOKEN_LIMIT_REACHED"} <= ERROR_CODES
    managers = [text for code, text in messages if code == "PERMISSION_DENIED" and "مدير الأمن السيبراني" in text]
    assert len(managers) >= 7 and all(text in CATALOG for text in managers)


def test_arabic_messages_name_fields_in_words_not_raw_keys():
    raw = [
        f"{where}: {text}" for (_, text), where in _messages().items() if re.search(r"\b[a-z][a-z0-9]*_[a-z0-9_]+\b|\b(?:enabled|done|true|false|null)\b", text)
    ]
    assert raw == []


def test_every_answer_the_ingress_writes_itself_reads_in_english():
    # NGINX answers some requests itself (deploy/nginx.conf): a body over the limit, too many uploads or downloads at
    # once, the application unreachable, the metrics path. Their messages are read in the English interface like the
    # application's own.
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    answers = re.findall(r'"code":"([A-Z_]+)","message":"([^"]+)"', conf)
    codes = {code for code, _ in answers}
    assert codes == {"BAD_REQUEST", "UPLOAD_TOO_LARGE", "TOO_MANY_UPLOADS", "TOO_MANY_DOWNLOADS", "SERVICE_UNAVAILABLE", "NOT_FOUND"}
    missing = [f"{code}: {text}" for code, text in answers if text not in CATALOG and code not in ERROR_CODES]
    assert missing == [], missing

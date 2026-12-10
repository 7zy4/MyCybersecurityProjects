import ast
import inspect
import json
from functools import cache
from pathlib import Path

import pytest

import tools.generate_openapi as generator
from tools.generate_openapi import generate

ROOT = Path(__file__).resolve().parents[2]


def _document_path(rule) -> str:
    normalized = rule.rule
    for argument in rule.arguments:
        normalized = (
            normalized.replace(f"<int:{argument}>", "{" + argument + "}")
            .replace(f"<path:{argument}>", "{" + argument + "}")
            .replace(f"<{argument}>", "{" + argument + "}")
        )
    return normalized


def _service_rules(app):
    return [rule for rule in app.url_map.iter_rules() if rule.rule.startswith(("/api/", "/health/"))]


@pytest.mark.documentation
def test_the_committed_specification_is_what_the_generator_writes() -> None:
    # Read from the repository root, so the check holds from any working directory and before CI's diff step.
    committed = json.loads((ROOT / "docs" / "api" / "openapi.yaml").read_text(encoding="utf-8"))
    assert committed == generate()


def test_every_service_route_is_documented_with_its_responses_and_credentials(app) -> None:
    document = generate()
    paths = document["paths"]
    assert isinstance(paths, dict)
    assert set(paths) == {_document_path(rule) for rule in _service_rules(app)}
    schemes = set(document["components"]["securitySchemes"])
    public = set()
    for path, item in paths.items():
        for method, operation in item.items():
            assert operation["responses"], f"{method.upper()} {path}"
            names = {name for requirement in operation["security"] for name in requirement}
            assert names <= schemes, f"{method.upper()} {path}"
            if not names:
                public.add((path, method.upper()))
    # Only these answer before anyone is known; every other operation names a credential.
    assert public == {("/api/auth/login", "POST"), ("/api/auth/register", "POST"), ("/api/auth/csrf", "GET"), ("/health/live", "GET"), ("/health/ready", "GET")}


# Reading a view's source for the statuses it answers: the view's body and every socify function it calls, directly or
# through other socify functions, wherever they live. A helper that hands its caller's status to error_response counts
# the status each caller passes it.


@cache
def _module(module: str):
    relative = Path(*module.split("."))
    path, package = ROOT / relative.with_suffix(".py"), module.rsplit(".", 1)[0]
    if not path.exists():
        path, package = ROOT / relative / "__init__.py", module
    tree = ast.parse(path.read_text(encoding="utf-8"))
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level:
            base = package
            for _ in range(node.level - 1):
                base = base.rsplit(".", 1)[0]
            for alias in node.names:
                imports[alias.asname or alias.name] = (f"{base}.{node.module}" if node.module else base, alias.name)
    return functions, imports


def _resolve(module: str, name: str):
    functions, imports = _module(module)
    if name in functions:
        return module, name
    if name in imports:
        target, original = imports[name]
        try:
            return (target, original) if original in _module(target)[0] else None
        except FileNotFoundError:
            return None
    return None


def _status(node):
    return node.value if isinstance(node, ast.Constant) and type(node.value) is int and 100 <= node.value <= 599 else None


def _error_status(call: ast.Call):
    return call.args[2] if len(call.args) > 2 else next((keyword.value for keyword in call.keywords if keyword.arg == "status"), None)


def _callee(call: ast.Call):
    return call.func.id if isinstance(call.func, ast.Name) else getattr(call.func, "attr", None)


@cache
def _forwarded(module: str, name: str):
    node = _module(module)[0][name]
    parameters = [argument.arg for argument in node.args.args]
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and _callee(sub) == "error_response":
            status = _error_status(sub)
            if isinstance(status, ast.Name) and status.id in parameters:
                return parameters.index(status.id), status.id
    return None


def _own_statuses(module: str, node: ast.FunctionDef):
    found, calls = set(), []
    # The body only: the decorators' refusals (sign-in, permission) belong to the shared guards the generator adds.
    for sub in (inner for statement in node.body for inner in ast.walk(statement)):
        if isinstance(sub, ast.Call):
            if _callee(sub) == "error_response":
                found.add(_status(_error_status(sub)))
            elif _callee(sub) == "abort" and sub.args:
                found.add(_status(sub.args[0]))
            found.update(_status(keyword.value) for keyword in sub.keywords if keyword.arg == "status")
            target = _resolve(module, sub.func.id) if isinstance(sub.func, ast.Name) else None
            if target:
                calls.append(target)
                if forwarded := _forwarded(*target):
                    position, keyword = forwarded
                    found.add(_status(sub.args[position] if len(sub.args) > position else next((k.value for k in sub.keywords if k.arg == keyword), None)))
        if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Tuple) and len(sub.value.elts) >= 2:
            status = sub.value.elts[1]
            found.update(_status(option) for option in ([status.body, status.orelse] if isinstance(status, ast.IfExp) else [status]))
    return found - {None}, calls


def _code_statuses(module: str, name: str) -> set[int]:
    found, seen, queue = set(), set(), [(module, name)]
    while queue:
        current = queue.pop()
        if current in seen or current[1] == "error_response":
            continue
        seen.add(current)
        statuses, calls = _own_statuses(current[0], _module(current[0])[0][current[1]])
        found |= statuses
        queue.extend(calls)
    return found


def test_every_operation_lists_the_statuses_its_code_answers(app) -> None:
    operations = generate()["paths"]
    undeclared, unlisted = [], {}
    for rule in _service_rules(app):
        view = app.view_functions[rule.endpoint]
        if not getattr(view, "answers", None):
            undeclared.append(rule.endpoint)
            continue
        original = inspect.unwrap(view)
        assert original.__name__ in _module(original.__module__)[0], f"{rule.endpoint}: cannot read {original.__qualname__}"
        statuses = _code_statuses(original.__module__, original.__name__)
        for method in sorted(set(rule.methods or ()) - {"HEAD", "OPTIONS"}):
            listed = operations[_document_path(rule)][method.lower()]["responses"]
            if missing := sorted(status for status in statuses if str(status) not in listed):
                unlisted[f"{method} {rule.rule}"] = missing
            assert any(200 <= int(status) < 400 for status in listed), f"{method} {rule.rule} lists no success"
    assert not undeclared, f"views without @answers(...): {undeclared}"
    assert not unlisted, f"statuses the code answers but the document leaves out: {unlisted}"


def test_the_document_lists_real_success_statuses_and_no_guard_a_route_does_not_have() -> None:
    paths = generate()["paths"]
    assert set(paths["/health/ready"]["get"]["responses"]) == {"200", "503"}
    notes = paths["/api/incidents/{case_id}/notes"]["post"]["responses"]
    assert "201" in notes and "200" not in notes and {"401", "403", "404", "409", "422"} <= set(notes)
    assert {"200", "201", "202", "413", "429"} <= set(paths["/api/cases/{case_id}/imports"]["post"]["responses"])
    assert set(paths["/api/sources/{source_id}"]["delete"]["responses"]) >= {"204"} and "200" not in paths["/api/sources/{source_id}"]["delete"]["responses"]
    listing = paths["/api/incidents"]["get"]
    assert {parameter["name"] for parameter in listing["parameters"]} >= {"page", "page_size", "q", "status"} and "422" in listing["responses"]


def test_a_view_without_declared_statuses_stops_the_generator(monkeypatch) -> None:
    original = generator.create_app

    def with_undeclared_route(config):
        app = original(config)
        app.add_url_rule("/api/undeclared", "undeclared", lambda: "")
        return app

    monkeypatch.setattr(generator, "create_app", with_undeclared_route)
    with pytest.raises(ValueError, match="undeclared declares no statuses"):
        generate()


def test_a_description_cannot_add_a_status_the_view_does_not_answer() -> None:
    responses = generator.Responses("GET /api/example", {200, 404})
    responses["404"] = {"description": "Example unavailable"}
    with pytest.raises(ValueError, match="does not answer 409"):
        responses.update({"409": {"description": "Never answered"}})


# Reading a view's source for the request body it reads: request.get_json(), request.json, request.form, request.files,
# request.get_data(), request.data or request.stream, in the view or in any socify function it calls.
BODY_READS = {"get_json", "json", "form", "files", "get_data", "data", "stream"}
# A helper several views share validates more fields than some of them take; those views' declarations refuse the
# rest before the helper runs. socify.sources._source_payload checks every source field for POST /api/sources.
SHARED_HELPER_FIELDS = {
    "socify.sources.update_source": {"generate_ingest_key"},
    "socify.sources.create_case_siem_connector": {"default_case_id", "is_active"},
}


def _reads_request(node: ast.FunctionDef) -> bool:
    return any(
        isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id == "request" and sub.attr in BODY_READS
        for statement in node.body
        for sub in ast.walk(statement)
    )


def _calls(module: str, node: ast.FunctionDef):
    for sub in (inner for statement in node.body for inner in ast.walk(statement)):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and (target := _resolve(module, sub.func.id)):
            yield sub, target


def _reads_body(module: str, name: str) -> bool:
    seen, queue = set(), [(module, name)]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        node = _module(current[0])[0][current[1]]
        if _reads_request(node):
            return True
        queue.extend(target for _, target in _calls(current[0], node))
    return False


def _is_body(expr, names: set[str], module: str) -> bool:
    """Whether ``expr`` is the request body: read from the request, a name bound to it, or what a helper that reads the
    request returns."""
    if isinstance(expr, ast.Name):
        return expr.id in names
    if isinstance(expr, ast.Call) and _callee(expr) == "get_json":
        return isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Name) and expr.func.value.id == "request"
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id == "request" and expr.attr in {"form", "files", "json"}:
        return True
    if isinstance(expr, ast.BoolOp):
        return any(_is_body(value, names, module) for value in expr.values)
    if isinstance(expr, ast.IfExp):
        return _is_body(expr.body, names, module) or _is_body(expr.orelse, names, module)
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and (target := _resolve(module, expr.func.id)):
        return _reads_request(_module(target[0])[0][target[1]])
    return False


def _loop_constants(node: ast.FunctionDef) -> dict[str, set[str]]:
    """The string constants each loop over literals binds its names to: ``for key in ("start", "end")``."""
    loops: dict[str, set[str]] = {}
    for sub in ast.walk(node):
        if isinstance(sub, (ast.For, ast.comprehension)) and isinstance(sub.iter, (ast.Tuple, ast.List, ast.Set)):
            targets = sub.target.elts if isinstance(sub.target, ast.Tuple) else [sub.target]
            for element in sub.iter.elts:
                for target, value in zip(targets, element.elts if isinstance(element, ast.Tuple) else [element], strict=False):
                    if isinstance(target, ast.Name) and isinstance(value, ast.Constant) and isinstance(value.value, str):
                        loops.setdefault(target.id, set()).add(value.value)
    return loops


def _body_keys(module: str, name: str, seeds: frozenset[str] = frozenset(), seen=None) -> tuple[set[str], set[str]]:
    """The literal keys a view reads from its body, through itself and the helpers it hands the body to, and the keys it
    writes into the body itself (a default it fills in is not a field the client sends)."""
    seen = set() if seen is None else seen
    if (module, name, seeds) in seen:
        return set(), set()
    seen.add((module, name, seeds))
    node = _module(module)[0][name]
    names, grew = set(seeds), True
    while grew:
        grew = False
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and sub.value is not None and _is_body(sub.value, names, module):
                for target in sub.targets if isinstance(sub, ast.Assign) else [sub.target]:
                    if isinstance(target, ast.Name) and target.id not in names:
                        names.add(target.id)
                        grew = True
    loops = _loop_constants(node)

    def literal(key) -> set[str]:
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return {key.value}
        return loops.get(key.id, set()) if isinstance(key, ast.Name) else set()

    read, written = set(), set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr in {"get", "pop", "setdefault"} and sub.args:
            if _is_body(sub.func.value, names, module):
                read |= literal(sub.args[0])
        elif isinstance(sub, ast.Subscript) and _is_body(sub.value, names, module):
            (written if isinstance(sub.ctx, ast.Store) else read).update(literal(sub.slice))
        elif isinstance(sub, ast.Compare) and len(sub.ops) == 1 and isinstance(sub.ops[0], (ast.In, ast.NotIn)) and _is_body(sub.comparators[0], names, module):
            read |= literal(sub.left)
    for call, target in _calls(module, node):
        parameters = [argument.arg for argument in _module(target[0])[0][target[1]].args.args]
        handed = {parameters[index] for index, argument in enumerate(call.args) if index < len(parameters) and _is_body(argument, names, module)}
        handed |= {keyword.arg for keyword in call.keywords if keyword.arg and _is_body(keyword.value, names, module)}
        if handed or _reads_request(_module(target[0])[0][target[1]]):
            more_read, more_written = _body_keys(*target, frozenset(handed), seen)
            read |= more_read
            written |= more_written
    return read, written


def _declared_fields(view) -> set[str] | None:
    """The fields a view's closed bodies name; None when a body of it takes keys of the sender's own."""
    bodies = getattr(view, "request_body", ())
    if any(not body.closed for body in bodies):
        return None
    return {name for body in bodies for name in body.fields}


def test_every_view_that_reads_a_body_declares_it_and_no_other_does(app) -> None:
    undeclared, idle = [], []
    for rule in _service_rules(app):
        view = app.view_functions[rule.endpoint]
        original = inspect.unwrap(view)
        reads = _reads_body(original.__module__, original.__name__)
        if reads and not getattr(view, "request_body", ()):
            undeclared.append(rule.rule)
        elif getattr(view, "request_body", ()) and not reads:
            idle.append(rule.rule)
    assert not undeclared, f"views that read a request body without @request_body(...): {sorted(set(undeclared))}"
    assert not idle, f"views that declare a request body they never read: {sorted(set(idle))}"


def test_a_view_reads_no_body_field_its_declaration_refuses(app) -> None:
    # The declaration refuses any field it does not name, so a field the code reads but the declaration leaves out
    # would be refused before the code could read it, and the document would not show it either.
    unpublished = {}
    for rule in _service_rules(app):
        view = app.view_functions[rule.endpoint]
        declared = _declared_fields(view)
        if declared is None:
            continue
        original = inspect.unwrap(view)
        read, written = _body_keys(original.__module__, original.__name__)
        qualified = f"{original.__module__}.{original.__name__}"
        if missing := sorted(read - written - declared - SHARED_HELPER_FIELDS.get(qualified, set())):
            unpublished[f"{rule.rule} ({qualified})"] = missing
    assert not unpublished, f"body fields the code reads but its declaration refuses: {unpublished}"


def test_the_request_body_check_is_innermost_so_the_guards_answer_first(app) -> None:
    misplaced = []
    for rule in _service_rules(app):
        view = app.view_functions[rule.endpoint]
        if not getattr(view, "request_body", ()):
            continue
        original = inspect.unwrap(view)
        decorators = _module(original.__module__)[0][original.__name__].decorator_list
        last = decorators[-1] if decorators else None
        if not (isinstance(last, ast.Call) and isinstance(last.func, ast.Name) and last.func.id == "request_body"):
            misplaced.append(rule.rule)
        # A case named in the body is read by the case guards, so the body that names it must take it.
        policy = getattr(view, "case_policy", None)
        if policy is not None and policy.case_from == "body":
            assert "case_id" in {name for body in view.request_body for name in body.fields}, rule.rule
    assert not misplaced, f"@request_body(...) is not directly above the def: {sorted(set(misplaced))}"


def test_every_published_request_body_names_its_fields() -> None:
    generic = []
    for path, item in generate()["paths"].items():
        for method, operation in item.items():
            for media, content in operation.get("requestBody", {}).get("content", {}).items():
                schema = content["schema"]
                named = "oneOf" in schema or schema.get("properties") or "maxProperties" in schema
                described = schema.get("type") != "object" and schema.get("description")
                if not (named or described or (schema.get("properties") == {} and schema.get("additionalProperties") is False)):
                    generic.append(f"{method.upper()} {path} {media}")
                if schema.get("additionalProperties") is False:
                    assert "422" in operation["responses"], f"{method.upper()} {path} refuses unknown fields but lists no 422"
    assert not generic, f"request bodies that do not say which fields they take: {generic}"


def test_a_field_the_view_refuses_is_not_published_and_a_published_one_passes(client, database, login_as, autopsy_case) -> None:
    operation = generate()["paths"]["/api/incidents/{case_id}/notes"]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert schema["additionalProperties"] is False and "colour" not in schema["properties"] and "body" in schema["properties"]
    login_as("analyst")
    refused = client.post(f"/api/incidents/{autopsy_case}/notes", json={"body": "Checked the proxy logs", "colour": "red", "pin": True})
    assert refused.status_code == 422
    assert refused.json["error"]["code"] == "UNKNOWN_FIELDS" and refused.json["error"]["details"]["fields"] == ["colour", "pin"]
    # Nothing was written: the refusal comes before the view.
    assert database.execute("SELECT COUNT(*) FROM case_notes WHERE case_id = ?", (autopsy_case,)).fetchone()[0] == 0
    published = {"body": "Checked the proxy logs", "visibility": "team"}
    assert set(published) <= set(schema["properties"])
    assert client.post(f"/api/incidents/{autopsy_case}/notes", json=published).status_code == 201
    # A body that is not an object is the view's own to refuse, with its own code.
    assert client.post(f"/api/incidents/{autopsy_case}/notes", json=["body"]).json["error"]["code"] != "UNKNOWN_FIELDS"


def test_a_form_body_is_held_to_the_fields_its_declaration_publishes(client) -> None:
    # The sign-in API reads a form as well as JSON; the form is published and refused alike.
    content = generate()["paths"]["/api/auth/login"]["post"]["requestBody"]["content"]
    for media in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data"):
        assert content[media]["schema"]["additionalProperties"] is False and set(content[media]["schema"]["properties"]) == {"email", "password", "mfa_code"}
    refused = client.post("/api/auth/login", data={"email": "analyst@socify.local", "password": "not the password", "remember": "1"})
    assert refused.status_code == 422 and refused.json["error"]["details"]["fields"] == ["remember"]


def _carries_what_is_required(schema: dict, body: dict) -> bool:
    """Whether a body carries what a published schema requires: every field in required, and of each anyOf group (one
    value under its current and an older name) one field, with a value where the group refuses null."""
    if not set(schema.get("required", ())) <= set(body):
        return False
    for group in [schema] if "anyOf" in schema else schema.get("allOf", []):
        if not any(
            all(name in body and (body[name] is not None or branch.get("properties", {}).get(name) != {"not": {"type": "null"}}) for name in branch["required"])
            for branch in group["anyOf"]
        ):
            return False
    return True


# Bodies that differ only in the fields they carry, and whether the view takes each: the published schema requires
# exactly what the view refuses a body without, a value it reads under a current and an older name included.
REQUIRED_PRESENCE = {
    ("/api/watchlist", "post"): (
        ({"value": "198.51.100.240"}, False),
        ({"value": "198.51.100.240", "indicator_type": None}, False),
        ({"indicator_type": "ip"}, False),
        ({"value": "198.51.100.240", "indicator_type": "ip"}, True),
        ({"value": "198.51.100.241", "type": "ip"}, True),
        ({"value": "198.51.100.242", "indicator_type": None, "type": "ip"}, True),
    ),
    ("/api/incidents/{case_id}/notes", "post"): (
        ({"visibility": "team"}, False),
        ({"body": "Checked the proxy logs"}, True),
        ({"note": "Checked the proxy logs", "visibility": "private"}, True),
    ),
}


def test_the_document_requires_what_the_view_refuses_a_body_without(client, login_as, autopsy_case) -> None:
    paths = generate()["paths"]
    login_as("analyst")
    for (path, method), bodies in REQUIRED_PRESENCE.items():
        schema = paths[path][method]["requestBody"]["content"]["application/json"]["schema"]
        url = path.replace("{case_id}", str(autopsy_case))
        for body, taken in bodies:
            answer = getattr(client, method)(url, json=body)
            assert (answer.status_code in {200, 201}) == taken, (url, body, answer.status_code, answer.json)
            assert _carries_what_is_required(schema, body) == taken, (url, body, schema.get("required"), schema.get("anyOf"))
    # The kind of indicator is published with the values the view takes (it reads them case-insensitively).
    watched = paths["/api/watchlist"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
    for name in ("indicator_type", "type"):
        assert watched[name]["enum"] == ["cidr", "domain", "email", "ip", "sha256", "url", None], name
    assert client.post("/api/watchlist", json={"value": "198.51.100.243", "indicator_type": "IP"}).status_code == 201


# Reading a view's source for the query parameters it reads: request.args read by a literal key (get, getlist, [] or
# in), by each constant a loop over literals binds the key to, or named in the set of keys a view takes
# (set(request.args) - {...}), in the view or any socify function it calls.


def _is_query(expr) -> bool:
    return isinstance(expr, ast.Attribute) and expr.attr == "args" and isinstance(expr.value, ast.Name) and expr.value.id == "request"


def _is_query_set(expr) -> bool:
    return isinstance(expr, ast.Call) and _callee(expr) == "set" and bool(expr.args) and _is_query(expr.args[0])


def _strings(expr) -> set[str]:
    elements = expr.elts if isinstance(expr, (ast.Set, ast.Tuple, ast.List)) else []
    return {element.value for element in elements if isinstance(element, ast.Constant) and isinstance(element.value, str)}


def _loop_bound(node: ast.FunctionDef) -> dict[int, set[str]]:
    """Each use of a name inside a loop over literals, with the constants that loop binds it to: the key read in
    ``for key in ("start", "end"): request.args.get(key)`` is start and end, and the same name in another loop is not."""
    bound: dict[int, set[str]] = {}
    for sub in ast.walk(node):
        if isinstance(sub, ast.For):
            loops, regions = [sub], sub.body
        elif isinstance(sub, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            loops, regions = sub.generators, [sub]
        else:
            continue
        for loop in loops:
            if not isinstance(loop.iter, (ast.Tuple, ast.List, ast.Set)):
                continue
            targets = loop.target.elts if isinstance(loop.target, ast.Tuple) else [loop.target]
            constants: dict[str, set[str]] = {}
            for element in loop.iter.elts:
                for target, value in zip(targets, element.elts if isinstance(element, ast.Tuple) else [element], strict=False):
                    if isinstance(target, ast.Name) and isinstance(value, ast.Constant) and isinstance(value.value, str):
                        constants.setdefault(target.id, set()).add(value.value)
            for region in regions:
                for use in ast.walk(region):
                    if isinstance(use, ast.Name) and use.id in constants and isinstance(use.ctx, ast.Load):
                        bound.setdefault(id(use), set()).update(constants[use.id])
    return bound


@cache
def _own_query_keys(module: str, name: str) -> tuple[frozenset[str], frozenset[str] | None]:
    """The literal query keys a function reads, and the keys it takes when it refuses every other (None when it takes
    any)."""
    node = _module(module)[0][name]
    loops = _loop_bound(node)
    # A name bound to a set of keys, checked as set(request.args) - allowed.
    sets = {
        target.id: _strings(sub.value)
        for sub in ast.walk(node)
        if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Set)
        for target in sub.targets
        if isinstance(target, ast.Name)
    }

    def literal(key) -> set[str]:
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return {key.value}
        return loops.get(id(key), set())

    keys: set[str] = set()
    allowed: set[str] | None = None
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr in {"get", "getlist"} and sub.args and _is_query(sub.func.value):
            keys |= literal(sub.args[0])
        elif isinstance(sub, ast.Subscript) and _is_query(sub.value):
            keys |= literal(sub.slice)
        elif isinstance(sub, ast.Compare) and len(sub.ops) == 1 and isinstance(sub.ops[0], (ast.In, ast.NotIn)) and _is_query(sub.comparators[0]):
            keys |= literal(sub.left)
        elif isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Sub) and _is_query_set(sub.left):
            taken = sets.get(sub.right.id, set()) if isinstance(sub.right, ast.Name) else _strings(sub.right)
            allowed = taken if allowed is None else allowed & taken
    return frozenset(keys), None if allowed is None else frozenset(allowed)


def _query_keys(module: str, name: str) -> set[str]:
    """The query keys a view reads, itself or through the socify functions it calls. A view that refuses every key
    outside a set takes exactly that set: a helper's read of another key never sees a value there."""
    found, seen, queue = set(), set(), [(module, name)]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        found |= _own_query_keys(*current)[0]
        queue.extend(target for _, target in _calls(current[0], _module(current[0])[0][current[1]]))
    allowed = _own_query_keys(module, name)[1]
    return found if allowed is None else set(allowed)


def test_every_view_declares_the_query_parameters_it_reads_and_no_other(app) -> None:
    unpublished, idle = {}, {}
    for rule in _service_rules(app):
        view = app.view_functions[rule.endpoint]
        original = inspect.unwrap(view)
        read = _query_keys(original.__module__, original.__name__)
        declared = set(getattr(view, "query", {}))
        if missing := sorted(read - declared):
            unpublished[rule.rule] = missing
        if extra := sorted(declared - read):
            idle[rule.rule] = extra
    assert not unpublished, f"query parameters a view reads but does not declare with @query(...): {unpublished}"
    assert not idle, f"query parameters a view declares but never reads: {idle}"


def test_the_source_reading_finds_each_way_a_view_reads_the_query() -> None:
    # A helper's read counts for the view that calls it (log_query for the case logs), a loop over literals counts each
    # of them, and a view that refuses keys outside a set takes that set and nothing a helper reads beyond it.
    assert _query_keys("socify.autopsy_ingestion", "case_logs") == {"q", "severity", "start", "end", "job_id", "page", "limit"}
    assert _query_keys("socify.autopsy_chronology", "case_chronology") == {"q", "severity", "start", "end", "page", "limit"}
    assert _query_keys("socify.autopsy_soc", "monitoring") == {"channel", "page", "page_size", "q", "severity", "mine", "sort", "direction", "case_id"}
    assert _query_keys("socify.platform", "audit_logs") == {"q", "action", "resource", "result", "page", "page_size", "limit"}


def test_the_document_publishes_each_declared_query_parameter(app) -> None:
    paths = generate()["paths"]
    published = 0
    for rule in _service_rules(app):
        view = app.view_functions[rule.endpoint]
        declared = getattr(view, "query", {})
        for method in sorted(set(rule.methods or ()) - {"HEAD", "OPTIONS"}):
            parameters = {item["name"]: item for item in paths[_document_path(rule)][method.lower()].get("parameters", ()) if item["in"] == "query"}
            assert set(parameters) == set(declared), f"{method} {rule.rule}"
            for name, schema in declared.items():
                item = parameters[name]
                assert item["required"] is False and item.get("deprecated", False) == (name in view.query_deprecated), f"{method} {rule.rule} {name}"
                assert item["schema"] == {key: value for key, value in schema.items() if key != "description"}, f"{method} {rule.rule} {name}"
                assert item.get("description") == schema.get("description"), f"{method} {rule.rule} {name}"
                published += 1
    assert published >= 100
    audit = {item["name"]: item for item in paths["/api/audit"]["get"]["parameters"]}
    assert audit["limit"]["deprecated"] is True and "page_size" in audit["limit"]["description"] and "deprecated" not in audit["page_size"]
    intake = {item["name"] for item in paths["/api/intake/alerts"]["get"]["parameters"]}
    assert intake == {"status", "severity", "integration_id", "q", "mine", "since", "page"}
    ingest = {(item["name"], item["in"]) for item in paths["/api/sources/{source_id}/ingest"]["post"]["parameters"]}
    assert ingest == {("source_id", "path"), ("case_id", "query")}


def test_a_query_key_a_view_does_not_declare_is_still_served(client, login_as) -> None:
    # The declaration publishes; it refuses nothing. A list that takes any key keeps answering an old link that carries
    # one it no longer reads, and the older page size name of the audit search still sets the page size.
    login_as("admin")
    answer = client.get("/api/audit?limit=2&utm_source=bookmark")
    assert answer.status_code == 200 and answer.json["page_size"] == 2


def test_the_compliance_change_publishes_the_version_a_case_whose_compliance_never_changed_sends() -> None:
    body = generate()["paths"]["/api/cases/{case_id}/compliance"]["put"]["requestBody"]["content"]["application/json"]["schema"]
    assert body["properties"]["version"]["minimum"] == 0 and body["required"] == ["version"]

"""Statuses each API view answers and the request body it reads, declared on the view so the published API document
says what the code does.

Statuses. A view lists, with ``@answers(...)`` placed under its route decorators (and under ``@case_policy`` where it
has one), every status its own code decides: its success status or statuses and the refusals it returns itself or
through the helpers it calls. The refusals of the shared request guards (sign-in, permission, CSRF, API tokens, the
case guards, identifier bounds, the body size limit and the unknown-field check below) are not repeated here:
tools/generate_openapi.py adds them from the marks those guards read. A test reads each view's source and fails when
the code answers a status its declaration leaves out.

Request bodies. A view that reads a request body declares it with ``@request_body(...)`` placed directly above its
``def``, under every other decorator: each field with the JSON Schema of its value, the fields it requires (and, where
it reads one field under two names, that one of them is required), and whether it refuses fields it does not name. The declaration both feeds the published document and does that refusal
(422 UNKNOWN_FIELDS, the names in details.fields), so the two cannot disagree; being innermost, the check runs only
after sign-in, permission and the case guards have passed. The view itself still checks types, bounds and required
fields with its own codes. A view without a declaration takes no body.

Query parameters. A view that reads the query string declares, with ``@query(...)`` under ``@answers(...)``, every key
it reads there, itself or through the helpers it calls, with the JSON Schema of its value. The declaration feeds the
published document only; a test reads each view's source and fails when the two differ.
"""

import functools
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from flask import request

from .security import error_response

Schema = dict[str, Any]
JSON = "application/json"
FORM = "multipart/form-data"
URLENCODED = "application/x-www-form-urlencoded"
FORMS = (URLENCODED, FORM)
LARGEST_ID = 9223372036854775807  # SQLite's largest integer, the bound every identifier is checked against


def answers[F: Callable[..., Any]](*statuses: int) -> Callable[[F], F]:
    """Declare the statuses this view answers."""
    if not statuses or any(type(status) is not int or not 100 <= status <= 599 for status in statuses) or len(set(statuses)) != len(statuses):
        raise ValueError(f"invalid statuses {statuses}")
    if not any(200 <= status < 400 for status in statuses):
        raise ValueError(f"statuses {statuses} name no success")
    declared = frozenset(statuses)

    def declare(view: F) -> F:
        view.answers = declared  # type: ignore[attr-defined]
        return view

    return declare


def query[F: Callable[..., Any]](fields: Mapping[str, Schema], *, deprecated: Iterable[str] = ()) -> Callable[[F], F]:
    """Declare the query parameters this view reads, itself or through the helpers it calls, each with the JSON Schema of
    its value; placed under ``@answers(...)``. The generator publishes them. The declaration refuses nothing: a view that
    refuses a key it does not take does so in its own code, and every other view still serves a request carrying one (a
    bookmarked link or an older client keeps working). A test reads each view's source and fails when the view reads a
    key its declaration leaves out, or declares one it never reads. ``deprecated`` names the parameters kept only for
    older clients (their description says what replaces them)."""
    declared, old = dict(fields), frozenset(deprecated)
    if not declared or not old <= declared.keys():
        raise ValueError(f"invalid query declaration {sorted(declared)} with deprecated {sorted(old)}")

    def declare(view: F) -> F:
        view.query = declared  # type: ignore[attr-defined]
        view.query_deprecated = old  # type: ignore[attr-defined]
        return view

    return declare


# JSON Schema of one field's value. Only what the view itself checks is stated: its type, and its enumeration, format
# or bounds where it refuses anything outside them.


def _schema(kind: str, nullable: bool, description: str | None, rules: Mapping[str, Any]) -> Schema:
    schema: Schema = {"type": [kind, "null"] if nullable else kind}
    schema.update({key: value for key, value in rules.items() if value is not None})
    if description:
        schema["description"] = description
    return schema


def text(
    max_length: int | None = None,
    *,
    min_length: int | None = None,
    choices: Iterable[str] | None = None,
    format: str | None = None,
    pattern: str | None = None,
    nullable: bool = False,
    description: str | None = None,
    default: str | None = None,
) -> Schema:
    # A set is listed in sorted order, so the published document is the same from one run to the next.
    listed = None if choices is None else sorted(choices) if isinstance(choices, (set, frozenset)) else list(choices)
    values = None if listed is None else [*listed, *([None] if nullable else [])]
    return _schema(
        "string",
        nullable,
        description,
        {"minLength": min_length, "maxLength": max_length, "enum": values, "format": format, "pattern": pattern, "default": default},
    )


def integer(
    minimum: int | None = None, maximum: int | None = None, *, nullable: bool = False, description: str | None = None, default: int | None = None
) -> Schema:
    return _schema("integer", nullable, description, {"minimum": minimum, "maximum": maximum, "default": default})


def identifier(*, nullable: bool = False, description: str | None = None) -> Schema:
    """A record's identifier: a whole number SQLite can store."""
    return integer(1, LARGEST_ID, nullable=nullable, description=description)


def number(minimum: float | None = None, maximum: float | None = None, *, nullable: bool = False, description: str | None = None) -> Schema:
    return _schema("number", nullable, description, {"minimum": minimum, "maximum": maximum})


def boolean(*, nullable: bool = False, description: str | None = None) -> Schema:
    return _schema("boolean", nullable, description, {})


def array(
    items: Schema,
    *,
    min_items: int | None = None,
    max_items: int | None = None,
    unique: bool = False,
    nullable: bool = False,
    description: str | None = None,
) -> Schema:
    return _schema("array", nullable, description, {"items": items, "minItems": min_items, "maxItems": max_items, "uniqueItems": unique or None})


def structure(fields: Mapping[str, Schema], *, required: Iterable[str] = (), nullable: bool = False, description: str | None = None) -> Schema:
    """An object nested in a body whose keys the view checks itself, refusing any outside ``fields``."""
    rules: dict[str, Any] = {"properties": dict(fields), "additionalProperties": False}
    if names := sorted(set(required)):
        rules["required"] = names
    return _schema("object", nullable, description, rules)


def free_form(description: str, *, nullable: bool = False) -> Schema:
    """An object whose keys are the caller's own (a stored payload, a mapping): the view takes any key."""
    return _schema("object", nullable, description, {"additionalProperties": True})


def upload(description: str) -> Schema:
    """A file part of a multipart form."""
    return {"type": "string", "format": "binary", "description": description}


def either(*schemas: Schema, description: str | None = None) -> Schema:
    schema: Schema = {"oneOf": list(schemas)}
    if description:
        schema["description"] = description
    return schema


@dataclass(frozen=True)
class Body:
    """One form a request body may take: its media type, fields and the fields it requires.

    closed: a field outside ``fields`` is refused (published as additionalProperties false); open: other keys are the
    caller's own and kept or ignored. optional: the request may come without a body at all. variants: the body is one
    of these objects (by title), as a path parameter chooses; ``fields`` is then every field any of them names. whole:
    the body is not an object of named fields but a document in the sender's own format (a vendor's alert batch, a log
    stream), published with this schema under its media type (any type, ``*/*``, where the view reads the bytes
    whatever they are labelled) and never checked field by field. required_any: groups of fields, each naming one value
    under its current name and an older one; the body carries at least one field of every group, with a value (not
    null), published as anyOf."""

    media: str
    fields: Mapping[str, Schema]
    required: frozenset[str] = frozenset()
    closed: bool = True
    optional: bool = False
    description: str | None = None
    variants: Mapping[str, Schema] | None = None
    whole: Schema | None = None
    required_any: tuple[tuple[str, ...], ...] = ()

    def __post_init__(self) -> None:
        for group in self.required_any:
            if len(group) < 2 or not set(group) <= set(self.fields) or set(group) & self.required:
                raise ValueError(f"required_any group {group} must name two declared fields or more, none of them required on its own")
        if self.media not in {JSON, *FORMS} and self.whole is None:
            raise ValueError(f"unsupported body media {self.media}")
        if not self.required <= set(self.fields):
            raise ValueError(f"required fields {sorted(self.required - set(self.fields))} are not declared")
        if self.variants is not None and set(self.fields) != {name for variant in self.variants.values() for name in variant["properties"]}:
            raise ValueError("the fields of a body with variants are the fields its variants name")
        if self.whole is not None and (self.fields or self.closed or self.required or self.variants is not None):
            raise ValueError("a body in the sender's own format names no fields and refuses none")

    def schema(self) -> Schema:
        schema: Schema
        if self.whole is not None:
            schema = dict(self.whole)
        elif self.variants is not None:
            schema = {"oneOf": [{"title": title, **variant} for title, variant in self.variants.items()]}
        else:
            schema = {"type": "object", "properties": dict(self.fields), "additionalProperties": not self.closed}
        if self.required:
            schema["required"] = sorted(self.required)
        groups = [{"anyOf": [{"required": [name], "properties": {name: {"not": {"type": "null"}}}} for name in group]} for group in self.required_any]
        if len(groups) == 1:
            schema.update(groups[0])
        elif groups:
            schema["allOf"] = groups
        if self.description:
            schema["description"] = self.description
        return schema

    def names(self) -> set[str]:
        """The field names this request sent in this body's media."""
        if self.media in FORMS:
            return set(request.form) | set(request.files)
        data = request.get_json(silent=True)
        return set(data) if isinstance(data, dict) else set()


def form(fields: Mapping[str, Schema], *, required: Iterable[str] = (), closed: bool = True, description: str | None = None) -> Body:
    """A multipart form (a file upload): its parts by name, file and text parts alike."""
    return Body(FORM, fields, frozenset(required), closed, False, description)


def request_body[F: Callable[..., Any]](
    fields: Mapping[str, Schema] | Body | None = None,
    /,
    *alternatives: Body,
    required: Iterable[str] = (),
    required_any: Iterable[Iterable[str]] = (),
    closed: bool = True,
    optional: bool = False,
    description: str | None = None,
    variants: Mapping[str, Schema] | None = None,
    whole: Schema | None = None,
    media: str = JSON,
    forms: bool = False,
) -> Callable[[F], F]:
    """Declare the body this view reads, and refuse a field it does not name.

    ``fields`` is a JSON object's fields, ``variants`` the objects it may be (each built with ``structure``), or
    ``whole`` the schema of a document in the sender's own format (sent as ``media``); ``alternatives`` are other forms
    the same view takes (a multipart upload of the same thing), and a view that takes only a form passes that alone.
    ``forms``: the view reads the same object from a form too (socify.auth._payload), urlencoded or multipart, whose
    parts are text, so the form takes the text fields only. ``required_any``: for a value the view reads under two names
    (its current one and an older one), the names, of which the body must carry one (Body.required_any). Place it
    directly above the ``def``: it wraps the view itself, so the guards above it answer first."""
    if isinstance(fields, Body):
        alternatives, fields = (fields, *alternatives), None
    if (fields is not None) + (variants is not None) + (whole is not None) > 1:
        raise ValueError("declare fields, variants or a whole document, only one of them")
    if variants is not None:
        fields = {name: field for variant in variants.values() for name, field in variant["properties"].items()}
    if whole is not None:
        fields, closed = {}, False
    groups = tuple(tuple(group) for group in required_any)
    bodies = (
        (Body(media, dict(fields), frozenset(required), closed, optional, description, variants, whole, groups),) if fields is not None else ()
    ) + alternatives
    if forms:
        if fields is None or variants is not None or whole is not None:
            raise ValueError("a form reads the named fields of a JSON object")
        texts = {name: field for name, field in fields.items() if field.get("type") in ("string", ["string", "null"])}
        text_groups = tuple(group for group in groups if set(group) <= texts.keys())
        bodies += tuple(Body(kind, texts, frozenset(required) & texts.keys(), closed, optional, description, required_any=text_groups) for kind in FORMS)
    if not bodies or len({body.media for body in bodies}) != len(bodies):
        raise ValueError("declare one body per media type")

    def declare(view: F) -> F:
        @functools.wraps(view)
        def checked(*args: Any, **kwargs: Any) -> Any:
            body = _sent(bodies)
            if body is not None and body.closed and (unknown := sorted(body.names() - set(body.fields))):
                return error_response("UNKNOWN_FIELDS", "الطلب يحتوي حقولًا غير معروفة", 422, {"fields": unknown[:20]})
            return view(*args, **kwargs)

        checked.request_body = bodies  # type: ignore[attr-defined]
        return checked  # type: ignore[return-value]

    return declare


def _sent(bodies: tuple[Body, ...]) -> Body | None:
    """The declared body matching what this request sent; None for anything else, which the view refuses itself."""
    media = request.mimetype if request.mimetype in FORMS else JSON if request.is_json else None
    return next((body for body in bodies if body.media == media), None)

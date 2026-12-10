import math

from flask import Request

from .validation import UNPAIRED_SURROGATE


class StructureLimitError(RuntimeError):
    pass


class NumericInputError(RuntimeError):
    pass


class TextEncodingError(RuntimeError):
    """A string or an object key holds an unpaired surrogate (a JSON escape for half of a pair written alone): no column,
    hash or page can encode it. Only a client that built its JSON wrongly sends one, never a keyboard or a paste."""


def validate_json_structure(value, max_nodes=200000, limit_numbers=False, check_text=False):
    pending, visited = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if depth > 32 or visited > max_nodes:
            raise StructureLimitError("JSON structure exceeds configured depth or item budget")
        if limit_numbers and (type(item) is int and not -(2**63) <= item <= 2**63 - 1 or type(item) is float and not math.isfinite(item)):
            raise NumericInputError("JSON number is outside the supported finite range")
        if check_text and (
            isinstance(item, str) and UNPAIRED_SURROGATE.search(item) or isinstance(item, dict) and any(UNPAIRED_SURROGATE.search(key) for key in item)
        ):
            raise TextEncodingError("JSON text holds an unpaired surrogate")
        children = item.values() if isinstance(item, dict) else item if isinstance(item, list) else ()
        if visited + len(pending) + len(children) > max_nodes:
            raise StructureLimitError("JSON structure exceeds configured item budget")
        pending.extend((child, depth + 1) for child in children)


# Uploads that may be larger than SOCIFY_MAX_UPLOAD_BYTES, by exact path: CISA's KEV catalogue (16 MiB) and a case
# capsule. The limit applies before any form parsing, including the CSRF check that reads the form, so a view that
# raised the limit itself would be too late. deploy/nginx.conf gives the same paths a matching client_max_body_size.
MULTIPART_SLACK = 64 * 1024
LARGE_UPLOAD_LIMITS = {
    "/api/enrichment/kev": 16 * 1024 * 1024 + MULTIPART_SLACK,
    "/api/cases/import-capsule": (64 * 1024 * 1024 + 512 * 1024) + MULTIPART_SLACK,
}


class BoundedRequest(Request):
    @property
    def max_content_length(self) -> int | None:
        configured = super().max_content_length
        larger = LARGE_UPLOAD_LIMITS.get(self.path) if self._max_content_length is None else None
        if larger is None or configured is None:
            return configured
        return max(configured, larger)

    @max_content_length.setter
    def max_content_length(self, value: int | None) -> None:
        self._max_content_length = value

    def get_json(self, force=False, silent=False, cache=True):
        result = super().get_json(force=force, silent=silent, cache=cache)
        # Every JSON route is checked here before any work is done; a body parsed elsewhere (an uploaded file) that
        # reaches a write with such text is answered by the UnicodeEncodeError handler instead (socify.errors).
        validate_json_structure(result, limit_numbers=True, check_text=True)
        return result

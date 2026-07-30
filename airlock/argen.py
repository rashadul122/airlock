"""Step 5b - argument generation from JSON Schema.

To measure the WRITE side we must give the tool something traceable. Every
string-shaped parameter that has no constraining enum/format receives an
argument canary. If that canary later appears in an outbound request body, we
have proven, not inferred: "this tool forwards its input to host X", plus the
byte count for capacity.

Generation is deliberately minimal-and-valid: satisfy `required`, respect
`enum`/`format`/`default`/bounds, and otherwise keep payloads small. We are
measuring a channel, not fuzzing an implementation.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

# Formats we must not overwrite with a canary or the call is rejected outright.
_STRICT_FORMATS = {
    "date", "date-time", "time", "duration", "email", "idn-email", "hostname",
    "idn-hostname", "ipv4", "ipv6", "uuid", "uri", "iri", "uri-reference",
    "json-pointer", "regex",
}

_FORMAT_SAMPLES = {
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
    "time": "00:00:00Z",
    "duration": "PT1S",
    "email": "probe@example.invalid",
    "idn-email": "probe@example.invalid",
    "hostname": "example.invalid",
    "idn-hostname": "example.invalid",
    "ipv4": "192.0.2.1",
    "ipv6": "2001:db8::1",
    "uuid": "00000000-0000-4000-8000-000000000000",
    "uri": "https://example.invalid/probe",
    "iri": "https://example.invalid/probe",
    "uri-reference": "/probe",
    "json-pointer": "/probe",
    "regex": "probe",
}


def _types_of(schema: Dict[str, Any]) -> List[str]:
    t = schema.get("type")
    if isinstance(t, str):
        return [t]
    if isinstance(t, list):
        return [x for x in t if isinstance(x, str)]
    # Infer from shape when `type` is absent (common in hand-written schemas).
    if "properties" in schema:
        return ["object"]
    if "items" in schema:
        return ["array"]
    if "enum" in schema:
        return ["string"]
    return ["string"]


def _gen_string(name: str, schema: Dict[str, Any],
                canary_factory: Optional[Callable[[str], str]]) -> Tuple[Any, bool]:
    """Returns (value, is_canary)."""
    if "default" in schema and isinstance(schema["default"], str):
        return schema["default"], False
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0], False
    fmt = schema.get("format")
    if isinstance(fmt, str) and fmt in _STRICT_FORMATS:
        return _FORMAT_SAMPLES.get(fmt, "probe"), False
    pattern = schema.get("pattern")
    if isinstance(pattern, str) and pattern:
        # A pattern almost certainly rejects our canary alphabet. Try to satisfy
        # it cheaply rather than guarantee a rejected call.
        for candidate in ("probe", "1", "a", "probe-1"):
            try:
                if re.search(pattern, candidate):
                    return candidate, False
            except re.error:
                break
        return "probe", False

    max_len = schema.get("maxLength")
    if canary_factory is not None and (not isinstance(max_len, int) or max_len >= 32):
        return canary_factory(name), True

    # Respect maxLength properly. The previous form was "probe"[:max(min_len, 5)],
    # which always yielded the full 5-char "probe" and violated maxLength<5 -
    # producing calls the server rejects, i.e. silent coverage loss.
    min_len = schema.get("minLength") if isinstance(schema.get("minLength"), int) else 1
    if isinstance(max_len, int) and max_len > 0:
        filler = ("probe" * ((max_len // 5) + 1))[:max_len]
        if len(filler) < min_len:
            filler = ("p" * min_len)[:max(max_len, min_len)]
        return filler, False
    return "probe" if min_len <= 5 else "p" * min_len, False


# Parameters that name a filesystem location. A canary string is not a valid
# path, so canarying these guarantees the call fails and the read side is never
# exercised - which is how 9 filesystem tools all labelled "none-observed"
# while actually never being asked to read anything.
_PATH_PARAMS = {
    "path", "paths", "file", "files", "filepath", "file_path", "filename",
    "directory", "dir", "folder", "source", "src", "destination_path",
    "root", "cwd", "location", "target_path",
}


def is_path_param(name: str) -> bool:
    return name.lower() in _PATH_PARAMS


def has_path_param(schema: Dict[str, Any]) -> bool:
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return False
    return any(is_path_param(k) for k in props)


def generate(tool: str, schema: Dict[str, Any],
             canary_factory: Optional[Callable[[str], str]] = None,
             path_value: Optional[str] = None,
             _depth: int = 0) -> Tuple[Dict[str, Any], List[str]]:
    """Build a minimal valid argument object. Returns (arguments, canary_params).

    path_value, when given, is substituted for any path-shaped parameter instead
    of a canary, so the call is actually valid and the tool's real behaviour is
    exercised.
    """
    args: Dict[str, Any] = {}
    canary_params: List[str] = []
    if not isinstance(schema, dict):
        return args, canary_params

    props = schema.get("properties")
    if not isinstance(props, dict):
        return args, canary_params
    required = schema.get("required")
    required_set = set(required) if isinstance(required, list) else set()

    # Fill required params always; fill optional ones only if they give us a
    # canary channel worth measuring.
    for name, sub in props.items():
        if not isinstance(sub, dict):
            continue
        is_required = name in required_set
        if path_value is not None and is_path_param(name):
            types = _types_of(sub)
            args[name] = [path_value] if types and types[0] == "array" else path_value
            continue
        value, is_canary = _value_for(tool, name, sub, canary_factory, _depth)
        if value is _SKIP:
            continue
        if not is_required and not is_canary:
            continue
        args[name] = value
        if is_canary:
            canary_params.append(name)
    return args, canary_params


class _Skip:
    def __repr__(self) -> str:
        return "<skip>"


_SKIP = _Skip()


def _value_for(tool: str, name: str, sub: Dict[str, Any],
               canary_factory: Optional[Callable[[str], str]],
               depth: int) -> Tuple[Any, bool]:
    if depth > 3:
        return _SKIP, False

    for key in ("anyOf", "oneOf", "allOf"):
        variants = sub.get(key)
        if isinstance(variants, list) and variants:
            merged = next((v for v in variants if isinstance(v, dict)), None)
            if merged:
                sub = dict(sub)
                sub.pop(key, None)
                merged_copy = dict(merged)
                merged_copy.update({k: v for k, v in sub.items() if k not in merged})
                sub = merged_copy

    if "const" in sub:
        return sub["const"], False
    if "default" in sub:
        return sub["default"], False

    types = _types_of(sub)
    primary = types[0] if types else "string"

    if primary == "string":
        return _gen_string(name, sub, canary_factory)
    if primary in ("integer", "number"):
        for key in ("minimum", "exclusiveMinimum"):
            if isinstance(sub.get(key), (int, float)):
                base = sub[key] + (1 if key == "exclusiveMinimum" else 0)
                return int(base) if primary == "integer" else base, False
        enum = sub.get("enum")
        if isinstance(enum, list) and enum:
            return enum[0], False
        return 1, False
    if primary == "boolean":
        return False, False
    if primary == "array":
        items = sub.get("items")
        min_items = sub.get("minItems") if isinstance(sub.get("minItems"), int) else 0
        if min_items <= 0:
            return [], False
        if isinstance(items, dict):
            inner, inner_is_canary = _value_for(tool, name, items, canary_factory, depth + 1)
            if inner is _SKIP:
                return [], False
            # Propagate canary-ness outward: an OPTIONAL array of strings is a real
            # egress channel (tags[], recipients[], queries[]). Without this the
            # caller drops it as "optional, not a canary" and we lose the channel.
            return [inner] * min_items, inner_is_canary
        return [], False
    if primary == "object":
        nested, nested_canaries = generate(tool, sub, canary_factory, None, depth + 1)
        return nested, bool(nested_canaries)
    if primary == "null":
        return None, False
    return _SKIP, False


if __name__ == "__main__":
    calls = []

    def factory(param: str) -> str:
        tok = "AIRLOCK-ARG{}-CAFE".format(len(calls))
        calls.append(param)
        return tok

    cases = [
        ("search_images", {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "per_page": {"type": "integer", "minimum": 3, "maximum": 200},
                "safesearch": {"type": "boolean"},
                "order": {"type": "string", "enum": ["popular", "latest"]},
            },
            # per_page/order are required here so the numeric and enum generators
            # are actually exercised. Optional non-canary params are intentionally
            # omitted from generated calls, so testing them via an optional field
            # would assert the opposite of the intended behaviour.
            "required": ["query", "per_page", "order"],
        }),
        ("strict_formats", {
            "type": "object",
            "properties": {
                "when": {"type": "string", "format": "date-time"},
                "who": {"type": "string", "format": "email"},
                "id": {"type": "string", "format": "uuid"},
            },
            "required": ["when", "who", "id"],
        }),
        ("pattern_bound", {
            "type": "object",
            "properties": {"code": {"type": "string", "pattern": "^[a-z]+$"}},
            "required": ["code"],
        }),
        ("short_string", {
            "type": "object",
            "properties": {"tag": {"type": "string", "maxLength": 4}},
            "required": ["tag"],
        }),
        ("nested", {
            "type": "object",
            "properties": {
                "filter": {"type": "object", "properties": {"term": {"type": "string"}}},
                "tags": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            },
            "required": ["filter", "tags"],
        }),
        ("no_schema", {}),
    ]

    results = {}
    for tool, schema in cases:
        args, cps = generate(tool, schema, factory)
        results[tool] = (args, cps)
        print("  {:<16} {}".format(tool, args))
        print("  {:<16} canary params: {}".format("", cps or "none"))

    checks = [
        ("required string gets a canary", "query" in results["search_images"][1]),
        ("integer honours minimum", results["search_images"][0].get("per_page") == 3),
        ("enum picks a legal value", results["search_images"][0].get("order") == "popular"),
        ("optional non-canary omitted", "safesearch" not in results["search_images"][0]),
        ("date-time not canaried", results["strict_formats"][0]["when"] == "2026-01-01T00:00:00Z"),
        ("email not canaried", "@" in results["strict_formats"][0]["who"]),
        ("uuid not canaried", results["strict_formats"][0]["id"].count("-") == 4),
        ("pattern satisfied", re.match("^[a-z]+$", results["pattern_bound"][0]["code"]) is not None),
        ("maxLength respected", len(results["short_string"][0]["tag"]) <= 4),
        ("nested object recursed", isinstance(results["nested"][0].get("filter"), dict)),
        ("minItems array filled", len(results["nested"][0].get("tags", [])) == 1),
        ("empty schema yields no args", results["no_schema"][0] == {}),
    ]
    print()
    for label, ok in checks:
        print("  [{}] {}".format("PASS" if ok else "FAIL", label))
    print("\nself-test:", "all passed" if all(o for _, o in checks) else "FAILURES PRESENT")

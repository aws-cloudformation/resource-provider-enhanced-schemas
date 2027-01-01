"""Assemble final schemas by applying patches to base schemas.

Produces two output formats:
- cfn-lint: content-addressed schemas with region mappings (providers/ + resources/)
- standard: flat per-resource-type files with custom keywords translated
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _navigate(target: Any, part: str) -> tuple[Any, bool]:
    """Navigate one level into a schema node. Returns (value, found)."""
    if isinstance(target, dict) and part in target:
        return target[part], True
    if isinstance(target, list):
        try:
            return target[int(part)], True
        except (ValueError, IndexError):
            return None, False
    return None, False


def apply_patches(
    schema: dict[str, Any], patches: list[dict[str, Any]]
) -> dict[str, Any]:
    """Apply RFC 6902-style JSON patches to a schema."""
    for patch in patches:
        op = patch.get("op")
        path = patch.get("path", "")
        value = patch.get("value")

        parts = [p for p in path.split("/") if p]
        if not parts:
            if op == "add" and isinstance(value, dict):
                schema.update(value)
            continue

        if op == "test":
            target = schema
            for part in parts:
                target, found = _navigate(target, part)
                if not found:
                    return schema
            if target != value:
                return schema
            continue

        target = schema
        for part in parts[:-1]:
            next_target, found = _navigate(target, part)
            if found:
                target = next_target
            elif isinstance(target, dict):
                target = target.setdefault(part, {})
            else:
                break

        key = parts[-1]
        if op == "add":
            if isinstance(target, list) and key == "-":
                target.append(value)
            elif isinstance(target, list):
                try:
                    target[int(key)] = value
                except (ValueError, IndexError):
                    pass
            elif isinstance(target, dict):
                target[key] = value
        elif op == "replace":
            if isinstance(target, dict) and key in target:
                target[key] = value
            elif isinstance(target, list):
                try:
                    target[int(key)] = value
                except (ValueError, IndexError):
                    pass
        elif op == "remove":
            if isinstance(target, dict) and key in target:
                del target[key]

    return schema


def assemble_schema(
    base_schema: dict[str, Any],
    patch_files: list[Path],
) -> dict[str, Any]:
    """Apply all patch files to a base schema."""
    schema = json.loads(json.dumps(base_schema))  # deep copy
    for patch_file in patch_files:
        patches = json.loads(patch_file.read_text())
        schema = apply_patches(schema, patches)
    return schema


# A property set to an empty array is dropped by CloudFormation before the
# request reaches the service, so an empty list must not count as "present" for
# our presence-based keywords. everit has no such notion, so we bake it into
# the translated (standard) form: "present" becomes "present and non-empty".
# The guard is type-agnostic -- minItems only constrains arrays, so it is a
# no-op for scalar properties and only excludes [] for list properties. This
# mirrors the cfn-lint engine change tracked in
# aws-cloudformation/cfn-lint#4789.
def _present(name: str) -> dict[str, Any]:
    return {"required": [name], "properties": {name: {"minItems": 1}}}


def _translate_required_xor(properties: list[str]) -> dict[str, Any]:
    return {"oneOf": [_present(p) for p in properties]}


def _translate_required_or(properties: list[str]) -> dict[str, Any]:
    return {"anyOf": [_present(p) for p in properties]}


def _translate_dependent_required(
    properties: dict[str, list[str]],
) -> dict[str, Any]:
    # Schema dependencies can ignore an empty trigger and guard each required value.
    dependencies = {}
    for prop, required in properties.items():
        if not required:
            continue
        dependencies[prop] = {
            "anyOf": [
                {"not": _present(prop)},
                {"allOf": [_present(name) for name in required]},
            ]
        }
    return {"dependencies": dependencies}


def _translate_dependent_excluded(
    properties: dict[str, list[str]],
) -> dict[str, Any]:
    # "if <prop> is present (non-empty), none of <exclusions> may be present
    # (non-empty)". Express this as
    # allOf[ anyOf[ not(prop), not(any exclusion) ] ] (if/then is not
    # permitted in these schemas).
    clauses: list[dict[str, Any]] = []
    for prop, exclusions in properties.items():
        clauses.append(
            {
                "anyOf": [
                    {"not": _present(prop)},
                    {"not": {"anyOf": [_present(e) for e in exclusions]}},
                ]
            }
        )
    return {"allOf": clauses}


def _translate_enum_case_insensitive(values: list[str]) -> dict[str, Any]:
    # everit / cfn-lint have no case-insensitive enum keyword, so express it as
    # a case-insensitive anchored pattern. The (?i) flag is placed at the very
    # start of the expression so it is honored by java.util.regex (everit) and
    # by Python's re/regex engines alike; each value is escaped so regex
    # metacharacters in enum members (e.g. "nodejs20.x") stay literal.
    alternatives = "|".join(re.escape(str(v)) for v in values)
    return {"pattern": f"(?i)^(?:{alternatives})$"}


_TRANSLATORS: dict[str, Any] = {
    "requiredXor": _translate_required_xor,
    "requiredOr": _translate_required_or,
    "dependentRequired": _translate_dependent_required,
    "dependentExcluded": _translate_dependent_excluded,
    "enumCaseInsensitive": _translate_enum_case_insensitive,
}

# Custom validation keywords with NO faithful Draft-7 equivalent. everit (EV's
# validator) ignores them silently, so leaving them in a "standard" artifact
# would look like an enforced constraint while enforcing nothing. We drop them
# from the standard outputs (and log it); the raw cfn-lint patches keep them,
# because cfn-lint has real handlers.
#   - maxUniqueItems: counts DISTINCT items (CloudWatch dedups actions);
#     maxItems counts duplicates too, so it would over-block valid templates.
# (uniqueKeys is NOT here: it degrades safely to uniqueItems:true, see below.)
_UNTRANSLATABLE: frozenset[str] = frozenset({"maxUniqueItems"})


def translate_custom_keywords(schema: Any) -> Any:
    """Translate custom validation keywords into standard JSON Schema.

    Walks the schema tree and replaces:
    - requiredXor -> oneOf with required
    - requiredOr -> anyOf with required
    - dependentRequired -> dependencies with presence checks
    - dependentExcluded -> allOf with anyOf/not
    - enumCaseInsensitive -> case-insensitive anchored pattern
    - uniqueKeys -> uniqueItems: true (safe subset: whole-item uniqueness,
      catches exact-duplicate objects with no false positives)

    Keywords in ``_UNTRANSLATABLE`` are dropped (no faithful Draft-7 form).
    """
    if isinstance(schema, list):
        return [translate_custom_keywords(item) for item in schema]
    if not isinstance(schema, dict):
        return schema

    result: dict[str, Any] = {}
    all_of: list[dict[str, Any]] = []

    for key, value in schema.items():
        if key in _UNTRANSLATABLE:
            logger.debug("Dropping untranslatable keyword %r from standard output", key)
            continue
        if key == "uniqueKeys":
            # degrade to whole-item uniqueness; idempotent if already present
            result["uniqueItems"] = True
        elif key in _TRANSLATORS:
            all_of.append(_TRANSLATORS[key](value))
        else:
            result[key] = translate_custom_keywords(value)

    if all_of:
        existing = result.get("allOf", [])
        result["allOf"] = existing + all_of

    return result


def _format_json(data: Any) -> str:
    return json.dumps(data, indent=1, separators=(",", ": "), sort_keys=True) + "\n"


def translate_patch_op(op: dict[str, Any]) -> dict[str, Any] | None:
    """Translate a single RFC 6902 patch op into standard JSON Schema.

    EV overlays our raw patches onto the live registry schema, so the custom
    keywords must be translated at the PATCH level (not only in the assembled
    schema). Cases handled:

    - the op's path targets a custom keyword leaf (e.g. ``/requiredXor``): the
      leaf is rewritten to its standard sibling (``oneOf``/``anyOf``/
      ``dependencies``/``pattern``) and the value is translated to match. The
      op keeps its exact parent location, so it applies as surgically as the
      original.
    - the op's path targets an UNTRANSLATABLE keyword leaf (``maxUniqueItems``):
      the op is dropped (returns ``None``), because everit would ignore it and
      no faithful Draft-7 form exists.
    - the op's path targets ``uniqueKeys``: rewritten to ``uniqueItems`` with
      value ``true`` (safe whole-item-uniqueness subset).
    - the op's value contains custom keywords nested inside a subschema: those
      are translated (or dropped) in place via ``translate_custom_keywords``.
    """
    path = op.get("path", "")
    parts = path.split("/")
    leaf = parts[-1] if parts else ""
    opname = op.get("op")
    if leaf in _UNTRANSLATABLE and opname in ("add", "replace"):
        logger.debug("Dropping untranslatable patch op at %s", path)
        return None

    new = dict(op)
    if "value" in new:
        new["value"] = translate_custom_keywords(new["value"])

    if opname in ("add", "replace"):
        if leaf == "uniqueKeys":
            parts[-1] = "uniqueItems"
            new["path"] = "/".join(parts)
            new["value"] = True
        elif leaf in _TRANSLATORS:
            # helper returns a single-key wrapper, e.g. {"oneOf": [...]}
            wrapper = _TRANSLATORS[leaf](op.get("value"))
            (new_leaf, new_value), = wrapper.items()
            parts[-1] = new_leaf
            new["path"] = "/".join(parts)
            new["value"] = new_value
    return new


def _as_dependency_schema(value: Any) -> Any:
    return {"required": value} if isinstance(value, list) else value


def _merge_colliding_adds(ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Translate ``ops``, merging ``add`` ops that would overwrite each other.

    A custom keyword (``dependentExcluded``/``dependentRequired``) translates
    to the same ``allOf``/``dependencies`` path as an explicit standard
    ``add``. Applied in order, the second ``add`` would replace the first, so
    the two are merged (``allOf`` lists concatenated, ``dependencies`` maps
    combined) when no other op touched that path in between. Anything else is
    emitted unchanged.
    """
    out: list[dict[str, Any]] = []
    # translated path -> (source leaf, index into ``out``)
    active: dict[str, tuple[str, int]] = {}
    for op in ops:
        t = translate_patch_op(op)
        if t is None:
            continue
        path = t.get("path", "")
        leaf = path.rsplit("/", 1)[-1]
        touched = [path, t.get("from", path)]
        for q in list(active):
            if any(
                q == p or q.startswith(p + "/") or p.startswith(q + "/")
                for p in touched
            ) and not (q == path and t.get("op") == "add"):
                del active[q]
        if t.get("op") != "add" or leaf not in ("allOf", "dependencies"):
            out.append(t)
            continue
        source = op.get("path", "").rsplit("/", 1)[-1]
        prev = active.get(path)
        if prev is not None and prev[0] != source:
            old = out[prev[1]]["value"]
            new = t["value"]
            if leaf == "allOf" and isinstance(old, list) and isinstance(new, list):
                out[prev[1]]["value"] = old + new
                continue
            if leaf == "dependencies" and isinstance(old, dict) and isinstance(new, dict):
                merged = dict(old)
                for key, dep in new.items():
                    if key in merged:
                        merged[key] = {"allOf": [
                            _as_dependency_schema(merged[key]),
                            _as_dependency_schema(dep),
                        ]}
                    else:
                        merged[key] = dep
                out[prev[1]]["value"] = merged
                continue
        active[path] = (source, len(out))
        out.append(t)
    return out


def assemble_standard_patches(schemas_dir: Path, output_dir: Path) -> int:
    """Write a translated (standard JSON Schema) copy of every patch file.

    Mirrors the ``patches/{providers,extensions}/<type>/<name>.json`` layout so
    a consumer (e.g. EV) can overlay the standard patches exactly where it
    overlays the raw ones, but with every custom keyword expressed in Draft-7
    (or dropped when no faithful equivalent exists).
    """
    patches_dir = schemas_dir / "patches"
    count = 0
    for src in sorted(patches_dir.rglob("*.json")):
        ops = json.loads(src.read_text())
        if not isinstance(ops, list):
            continue
        translated = _merge_colliding_adds(ops)
        rel = src.relative_to(patches_dir)
        out_file = output_dir / rel
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(_format_json(translated))
        count += 1

    logger.info("Wrote %d standard patch files to %s", count, output_dir)
    return 0


def _get_patch_files(patches_dir: Path, resource_type: str) -> list[Path]:
    dir_name = resource_type.replace("::", "_").lower()
    patch_dir = patches_dir / dir_name
    if patch_dir.exists():
        return sorted(patch_dir.glob("*.json"))
    return []


def _get_all_patch_files(schemas_dir: Path, resource_type: str) -> list[Path]:
    """Get patch files from both providers and extensions in order."""
    dir_name = resource_type.replace("::", "_").lower()
    files: list[Path] = []
    providers_dir = schemas_dir / "patches" / "providers" / dir_name
    if providers_dir.exists():
        files.extend(sorted(providers_dir.glob("*.json")))
    extensions_dir = schemas_dir / "patches" / "extensions" / dir_name
    if extensions_dir.exists():
        files.extend(sorted(extensions_dir.glob("*.json")))
    return files


def _assemble_resource(
    resource_type: str,
    schema_hash: str,
    resources_dir: Path,
    schemas_dir: Path,
) -> dict[str, Any] | None:
    schema_file = resources_dir / f"{schema_hash}.json"
    if not schema_file.exists():
        return None
    base = json.loads(schema_file.read_text())
    patch_files = _get_all_patch_files(schemas_dir, resource_type)
    return assemble_schema(base, patch_files)


def assemble_all(
    schemas_dir: Path, output_dir: Path, standard: bool = False
) -> int:
    """Assemble all schemas and write to output_dir.

    Default: produces providers/{region}.json + resources/{hash}.json
    (content-addressed with region mappings, custom keywords preserved).

    With standard=True: produces flat {resource_type}.json files with
    custom keywords translated to standard JSON Schema.
    """
    providers_dir = schemas_dir / "providers"
    resources_dir = schemas_dir / "resources"

    if standard:
        return _assemble_standard(
            providers_dir, resources_dir, schemas_dir, output_dir,
        )
    return _assemble_cfnlint(
        providers_dir, resources_dir, schemas_dir, output_dir,
    )


def _assemble_cfnlint(
    providers_dir: Path,
    resources_dir: Path,
    schemas_dir: Path,
    output_dir: Path,
) -> int:
    """Assemble with region mappings and content-addressed schemas."""
    out_resources = output_dir / "resources"
    out_providers = output_dir / "providers"
    out_resources.mkdir(parents=True, exist_ok=True)
    out_providers.mkdir(parents=True, exist_ok=True)

    type_to_assembled: dict[str, dict] = {}
    provider_files = sorted(providers_dir.glob("*.json"))
    primary = providers_dir / "us-east-1.json"
    if primary.exists():
        provider_files = [primary] + [f for f in provider_files if f != primary]
    for provider_file in provider_files:
        mappings = json.loads(provider_file.read_text())
        for resource_type, schema_hash in mappings.items():
            if resource_type in type_to_assembled:
                continue
            assembled = _assemble_resource(
                resource_type, schema_hash, resources_dir, schemas_dir,
            )
            if assembled:
                type_to_assembled[resource_type] = assembled

    schema_to_hash: dict[str, str] = {}
    for resource_type, schema in type_to_assembled.items():
        content = json.dumps(schema, sort_keys=True)
        h = hashlib.sha256(content.encode()).hexdigest()[:16]
        schema_to_hash[resource_type] = h
        out_file = out_resources / f"{h}.json"
        if not out_file.exists():
            out_file.write_text(_format_json(schema))

    for provider_file in sorted(providers_dir.glob("*.json")):
        mappings = json.loads(provider_file.read_text())
        out_mappings = {}
        for resource_type in sorted(mappings.keys()):
            if resource_type in schema_to_hash:
                out_mappings[resource_type] = schema_to_hash[resource_type]
        out_file = out_providers / provider_file.name
        out_file.write_text(_format_json(out_mappings))

    logger.info(
        "Assembled %d schemas (%d unique) to %s",
        len(schema_to_hash), len(set(schema_to_hash.values())), output_dir,
    )
    return 0


def _assemble_standard(
    providers_dir: Path,
    resources_dir: Path,
    schemas_dir: Path,
    output_dir: Path,
) -> int:
    """Assemble flat per-resource-type files with standard JSON Schema."""
    output_dir.mkdir(parents=True, exist_ok=True)

    # Collect all resource types across all regions, prefer us-east-1 hash
    all_types: dict[str, str] = {}
    us_east_1 = providers_dir / "us-east-1.json"
    if us_east_1.exists():
        all_types.update(json.loads(us_east_1.read_text()))

    for provider_file in sorted(providers_dir.glob("*.json")):
        mappings = json.loads(provider_file.read_text())
        for resource_type, schema_hash in mappings.items():
            if resource_type not in all_types:
                all_types[resource_type] = schema_hash

    count = 0
    for resource_type, schema_hash in sorted(all_types.items()):
        assembled = _assemble_resource(
            resource_type, schema_hash, resources_dir, schemas_dir,
        )
        if not assembled:
            continue

        assembled = translate_custom_keywords(assembled)
        dir_name = resource_type.replace("::", "_").lower()
        out_file = output_dir / f"{dir_name}.json"
        out_file.write_text(_format_json(assembled))
        count += 1

    logger.info("Assembled %d standard schemas to %s", count, output_dir)
    return 0

#!/usr/bin/env python3
import argparse
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from jsonschema import validate, ValidationError

ROOT = Path(__file__).resolve().parent.parent
SERVERS_DIR = ROOT / "servers"
EXAMPLE_PATH = ROOT / "example" / "slug.json"
SCHEMA_PATH = ROOT / "schema" / "server.schema.json"
DIST_DIR = ROOT / "dist"

# Apenas servidores nesta lista podem declarar "official": true
ALLOWED_OFFICIAL_IDS = {"primus"}

# Regiões suportadas no diretório público (CN é explicitamente não suportada)
ALLOWED_REGIONS = {"NA", "SA", "EU", "AS", "OC", "AF", "ME", "GLOBAL"}
UNSUPPORTED_REGIONS = {"CN"}

# Tags permitidas (sempre em inglês). "official" é reservada e injetada no build.
RESERVED_SYSTEM_TAGS = {"official"}
ALLOWED_TAGS = {
    "standard",
    "fast",
    "hardcore",
    "casual",
    "pvp",
    "pve",
    "coop",
    "roleplay",
    "modded",
    "community",
    "seasonal",
}


def resolve_description_for_lang(entry: dict, lang_tag: str) -> str | None:
    descriptions: dict[str, str] = entry.get("descriptions") or {}
    fallback = entry.get("description")

    if not descriptions:
        return fallback

    # 1. Correspondência exata (case-insensitive, ex.: pt-BR)
    lower_map = {k.lower(): v for k, v in descriptions.items()}
    normalized = lang_tag.strip().lower()
    if normalized in lower_map:
        return lower_map[normalized]

    # 2. Idioma base (ex.: pt-BR -> pt)
    base_lang = normalized.split("-")[0]
    if base_lang in lower_map:
        return lower_map[base_lang]

    # 3. Qualquer variante do mesmo idioma base (ex.: pt -> pt-BR)
    for k, v in lower_map.items():
        if k.split("-")[0] == base_lang:
            return v

    # 4. Fallback em inglês
    for en_key in ("en-us", "en", "en-gb"):
        if en_key in lower_map:
            return lower_map[en_key]

    return fallback or next(iter(descriptions.values()), None)


def find_english_description(descriptions: dict[str, str]) -> tuple[str | None, str | None]:
    for preferred_key in ("en-US", "en", "en-GB"):
        if preferred_key in descriptions:
            return preferred_key, descriptions[preferred_key]
    for key, value in descriptions.items():
        if key.lower().split("-")[0] == "en":
            return key, value
    return None, None


def load_schema() -> dict:
    if not SCHEMA_PATH.exists():
        print(f"::error::Schema not found at {SCHEMA_PATH}", file=sys.stderr)
        sys.exit(1)
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def validate_single_entry(
    file_path: Path,
    schema: dict,
    *,
    is_example: bool = False,
) -> tuple[dict | None, list[str]]:
    errors: list[str] = []
    expected_id = file_path.stem

    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, [f"{file_path.name}: Invalid JSON ({exc})"]

    # Verificações explícitas antes do JSON Schema para mensagens de erro mais claras
    raw_region = data.get("region")
    if isinstance(raw_region, str):
        upper_region = raw_region.strip().upper()
        if upper_region in UNSUPPORTED_REGIONS:
            return None, [
                f"{file_path.name}: Region '{upper_region}' is a special case and is not supported in the public directory."
            ]
        if upper_region not in ALLOWED_REGIONS:
            return None, [
                f"{file_path.name}: Invalid region '{raw_region}'. Allowed regions: {sorted(ALLOWED_REGIONS)}"
            ]

    raw_tags = data.get("tags")
    if isinstance(raw_tags, list):
        for tag in raw_tags:
            if not isinstance(tag, str):
                continue
            normalized_tag = tag.strip().lower()
            if normalized_tag in RESERVED_SYSTEM_TAGS:
                errors.append(
                    f"{file_path.name}: Tag '{tag}' is reserved and automatically injected during build; remove it from source JSON."
                )
            elif tag not in ALLOWED_TAGS:
                errors.append(
                    f"{file_path.name}: Tag '{tag}' is not in the allowed English tags list: {sorted(ALLOWED_TAGS)}"
                )
        if errors:
            return None, errors

    try:
        validate(instance=data, schema=schema)
    except ValidationError as exc:
        return None, [f"{file_path.name}: Schema validation failed -> {exc.message}"]

    if data["id"] != expected_id:
        errors.append(
            f"{file_path.name}: Field 'id' ('{data['id']}') must match filename ('{expected_id}')"
        )

    base_url = data["baseUrl"].rstrip("/")
    data["baseUrl"] = base_url
    parsed = urlparse(base_url)
    if parsed.hostname in {"localhost", "127.0.0.1", "0.0.0.0"}:
        errors.append(
            f"{file_path.name}: Localhost/loopback URLs are not allowed in public directory"
        )

    if not is_example and data.get("official") is True and data["id"] not in ALLOWED_OFFICIAL_IDS:
        errors.append(
            f"{file_path.name}: Only maintainers can register 'official: true' servers"
        )

    # Normaliza e valida descriptions (deve coincidir exatamente com languages)
    raw_descriptions = data.get("descriptions")
    if isinstance(raw_descriptions, dict):
        cleaned_descriptions: dict[str, str] = {}
        for lang_key, text_val in raw_descriptions.items():
            trimmed = text_val.strip()
            if not trimmed:
                errors.append(
                    f"{file_path.name}: descriptions['{lang_key}'] cannot be blank"
                )
            else:
                cleaned_descriptions[lang_key] = trimmed

        declared_langs = set(data["languages"])
        desc_langs = set(cleaned_descriptions.keys())
        if desc_langs != declared_langs:
            missing = sorted(declared_langs - desc_langs)
            extra = sorted(desc_langs - declared_langs)
            details = []
            if missing:
                details.append(f"missing keys: {missing}")
            if extra:
                details.append(f"extra keys: {extra}")
            errors.append(
                f"{file_path.name}: 'descriptions' keys must match 'languages' exactly ({', '.join(details)})"
            )

        en_key, en_desc = find_english_description(cleaned_descriptions)
        raw_default_desc = data.get("description")
        if en_desc is not None:
            if raw_default_desc is None or raw_default_desc.strip() != en_desc:
                errors.append(
                    f"{file_path.name}: 'description' must be identical to descriptions['{en_key}']"
                )

        if cleaned_descriptions:
            data["descriptions"] = cleaned_descriptions
        else:
            data.pop("descriptions", None)

    # Garante que 'description' sempre tenha um fallback padrão
    default_desc = resolve_description_for_lang(data, "en-US")
    if default_desc:
        data["description"] = default_desc

    # Injeta automaticamente a tag 'official' para servidores oficiais na saída compilada
    existing_tags = list(data.get("tags") or [])
    if data.get("official") is True:
        data["tags"] = ["official", *[t for t in existing_tags if t != "official"]]
    elif existing_tags:
        data["tags"] = existing_tags

    return (None if errors else data), errors


def validate_directory(include_example: bool = True) -> tuple[list[dict], set[str]]:
    schema = load_schema()
    errors: list[str] = []

    if include_example:
        if not EXAMPLE_PATH.exists():
            errors.append(f"Example file not found at {EXAMPLE_PATH}")
        else:
            _, example_errors = validate_single_entry(
                EXAMPLE_PATH, schema, is_example=True
            )
            errors.extend(example_errors)

    server_files = sorted(SERVERS_DIR.glob("*.json"))
    if not server_files:
        errors.append("No server definition files found in servers/")

    seen_ids: set[str] = set()
    seen_urls: set[str] = set()
    entries: list[dict] = []
    collected_langs: set[str] = {"en"}

    for file_path in server_files:
        data, entry_errors = validate_single_entry(file_path, schema, is_example=False)
        if entry_errors or data is None:
            errors.extend(entry_errors)
            continue

        if data["id"] in seen_ids:
            errors.append(f"{file_path.name}: Duplicate server id '{data['id']}'")
            continue
        seen_ids.add(data["id"])

        url_key = data["baseUrl"].lower()
        if url_key in seen_urls:
            errors.append(f"{file_path.name}: Duplicate baseUrl '{data['baseUrl']}'")
            continue
        seen_urls.add(url_key)

        for lang_key in (data.get("descriptions") or {}).keys():
            collected_langs.add(lang_key.lower())

        entries.append(data)

    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        sys.exit(1)

    entries.sort(key=lambda item: (not item.get("official", False), item["name"].lower()))
    return entries, collected_langs


def cmd_validate(args: argparse.Namespace) -> None:
    entries, collected_langs = validate_directory(include_example=not args.skip_example)
    print(
        f"Validation passed: {len(entries)} server(s) verified "
        f"(locales: {', '.join(sorted(collected_langs))})."
    )


def cmd_build(args: argparse.Namespace) -> None:
    entries, collected_langs = validate_directory(include_example=not args.skip_example)

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    DIST_DIR.mkdir(parents=True, exist_ok=True)

    # Expande aliases de idioma base (ex.: se existe 'pt-br' e não existe 'pt', cria 'pt')
    locales_to_emit = set(collected_langs)
    for lang in list(collected_langs):
        base = lang.split("-")[0]
        if base not in locales_to_emit:
            locales_to_emit.add(base)

    # 1. Arquivo mestre retrocompatível (dist/servers.json)
    master_output = {
        "schemaVersion": 2,
        "generatedAt": generated_at,
        "count": len(entries),
        "availableLocales": sorted(locales_to_emit),
        "servers": entries,
    }
    output_file = DIST_DIR / "servers.json"
    output_file.write_text(
        json.dumps(master_output, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # 2. Arquivos pré-localizados enxutos por idioma (dist/servers.<lang>.json)
    for lang in sorted(locales_to_emit):
        localized_entries = []
        for entry in entries:
            item = copy.deepcopy(entry)
            resolved = resolve_description_for_lang(item, lang)
            if resolved is not None:
                item["description"] = resolved
            item.pop("descriptions", None)
            localized_entries.append(item)

        lang_output = {
            "schemaVersion": 2,
            "locale": lang,
            "generatedAt": generated_at,
            "count": len(localized_entries),
            "servers": localized_entries,
        }
        lang_file = DIST_DIR / f"servers.{lang}.json"
        lang_file.write_text(
            json.dumps(lang_output, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    print(
        f"Build succeeded: generated dist/servers.json + "
        f"{len(locales_to_emit)} locale bundle(s) for {len(entries)} server(s)."
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate and build the Herrcht public server registry."
    )
    subparsers = parser.add_subparsers(dest="command")

    validate_parser = subparsers.add_parser(
        "validate",
        help="Validate example and servers/*.json schemas and i18n consistency.",
    )
    validate_parser.add_argument(
        "--skip-example",
        action="store_true",
        help="Skip validating example/slug.json.",
    )
    validate_parser.set_defaults(func=cmd_validate)

    build_parser = subparsers.add_parser(
        "build",
        help="Validate registry and generate dist/servers.json and localized feeds.",
    )
    build_parser.add_argument(
        "--skip-example",
        action="store_true",
        help="Skip validating example/slug.json.",
    )
    build_parser.set_defaults(func=cmd_build)

    # Mantém retrocompatibilidade caso seja chamado sem subcomando
    raw_args = sys.argv[1:]
    if not raw_args or raw_args[0].startswith("-"):
        raw_args = ["build", *raw_args]

    args = parser.parse_args(raw_args)
    args.func(args)


if __name__ == "__main__":
    main()
#!/usr/bin/env python3
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from jsonschema import validate, ValidationError

ROOT = Path(__file__).resolve().parent.parent
SERVERS_DIR = ROOT / "servers"
SCHEMA_PATH = ROOT / "schema" / "server.schema.json"
DIST_DIR = ROOT / "dist"

# Apenas servidores nesta lista podem declarar "official": true
ALLOWED_OFFICIAL_IDS = {"primus"}


def main() -> None:
    if not SCHEMA_PATH.exists():
        print(f"::error::Schema not found at {SCHEMA_PATH}", file=sys.stderr)
        sys.exit(1)

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    server_files = sorted(SERVERS_DIR.glob("*.json"))

    if not server_files:
        print("::error::No server definition files found in servers/", file=sys.stderr)
        sys.exit(1)

    seen_ids: set[str] = set()
    seen_urls: set[str] = set()
    entries: list[dict] = []
    errors: list[str] = []

    for file_path in server_files:
        expected_id = file_path.stem
        try:
            data = json.loads(file_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{file_path.name}: Invalid JSON ({exc})")
            continue

        try:
            validate(instance=data, schema=schema)
        except ValidationError as exc:
            errors.append(f"{file_path.name}: Schema validation failed -> {exc.message}")
            continue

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

        if data["id"] in seen_ids:
            errors.append(f"{file_path.name}: Duplicate server id '{data['id']}'")
        seen_ids.add(data["id"])

        if base_url.lower() in seen_urls:
            errors.append(f"{file_path.name}: Duplicate baseUrl '{base_url}'")
        seen_urls.add(base_url.lower())

        if data.get("official") is True and data["id"] not in ALLOWED_OFFICIAL_IDS:
            errors.append(
                f"{file_path.name}: Only maintainers can register 'official: true' servers"
            )

        entries.append(data)

    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        sys.exit(1)

    # Ordena: servidores oficiais primeiro, depois alfabeticamente por nome
    entries.sort(key=lambda item: (not item.get("official", False), item["name"].lower()))

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    output = {
        "schemaVersion": 1,
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(entries),
        "servers": entries,
    }

    output_file = DIST_DIR / "servers.json"
    output_file.write_text(
        json.dumps(output, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Successfully validated {len(entries)} server(s) and generated {output_file}")


if __name__ == "__main__":
    main()
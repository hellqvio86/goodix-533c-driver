#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM from Cargo.toml and Cargo.lock using Python stdlib."""

import datetime
import json
import sys
import tomllib
import uuid
from pathlib import Path


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit(f"Usage: {sys.argv[0]} <Cargo.toml> <Cargo.lock> <out.cdx.json>")

    cargo_toml = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    cargo_lock = tomllib.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    out_path = Path(sys.argv[3])

    pkg = cargo_toml["package"]
    root_name = pkg["name"]
    root_version = pkg["version"]

    components = []
    for entry in cargo_lock.get("package", []):
        name = entry["name"]
        version = entry["version"]
        if name == root_name and version == root_version:
            continue
        comp = {
            "type": "library",
            "bom-ref": f"pkg:cargo/{name}@{version}",
            "name": name,
            "version": version,
            "purl": f"pkg:cargo/{name}@{version}",
        }
        if "checksum" in entry:
            comp["hashes"] = [{"alg": "SHA-256", "content": entry["checksum"]}]
        components.append(comp)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "bom-ref": f"pkg:cargo/{root_name}@{root_version}",
                "name": root_name,
                "version": root_version,
                "licenses": [{"license": {"id": pkg.get("license", "MIT")}}],
                "purl": f"pkg:cargo/{root_name}@{root_version}",
            },
        },
        "components": components,
    }

    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

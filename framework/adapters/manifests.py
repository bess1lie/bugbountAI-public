from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_manifest(adapter_id: str) -> dict[str, Any]:
    manifest_path = Path(__file__).parent / "manifests" / f"{adapter_id}.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"No manifest found for adapter: {adapter_id}")
    return json.loads(manifest_path.read_text())


def list_manifests() -> list[dict[str, Any]]:
    glob = Path(__file__).parent.glob("manifests/*.json")
    return [json.loads(p.read_text()) for p in sorted(glob)]


def get_capabilities() -> dict[str, list[str]]:
    caps: dict[str, list[str]] = {}
    for manifest in list_manifests():
        cap = manifest["capability"]
        if cap not in caps:
            caps[cap] = []
        caps[cap].append(manifest["id"])
    return caps

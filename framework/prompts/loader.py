from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any

from framework.paths import ensure_dir, get_config_dir, write_sensitive_text
from framework.prompts.models import PromptTemplate

logger = logging.getLogger(__name__)


class PromptLoadError(Exception):
    pass


class PromptLoader:
    def __init__(self, prompts_dir: str | Path | None = None):
        # Default to the writable data-home copy, never to a tracked source dir.
        self._prompts_dir = get_config_dir() / "prompts" if prompts_dir is None else Path(prompts_dir)
        if prompts_dir is None:
            self._bootstrap_default_prompts()
        self._file_cache: dict[str, tuple[float, PromptTemplate]] = {}

    def _bootstrap_default_prompts(self) -> None:
        """Copy shipped example prompts into the private data home on first run."""
        if any(self._prompts_dir.glob("*.json")):
            return
        source = Path(__file__).resolve().parents[2] / "configs" / "prompts"
        if not source.is_dir():
            return
        ensure_dir(self._prompts_dir)
        for item in source.glob("*.json"):
            target = self._prompts_dir / item.name
            if not target.exists():
                write_sensitive_text(target, item.read_text(encoding="utf-8"))

    def load_from_file(self, file_path: str | Path) -> PromptTemplate:
        fpath = Path(file_path)
        if not fpath.exists():
            raise PromptLoadError(f"Prompt file not found: {fpath}")

        mtime = fpath.stat().st_mtime
        cached = self._file_cache.get(str(fpath))
        if cached and cached[0] == mtime:
            return cached[1]

        try:
            data = json.loads(fpath.read_text())
            template = PromptTemplate.from_dict(data)
            self._file_cache[str(fpath)] = (mtime, template)
            return template
        except json.JSONDecodeError as e:
            raise PromptLoadError(f"Invalid JSON in prompt file {fpath}: {e}")
        except (KeyError, TypeError, ValueError) as e:
            raise PromptLoadError(f"Invalid prompt format in {fpath}: {e}")

    def load_from_directory(self, directory: str | Path | None = None) -> list[PromptTemplate]:
        search_dir = Path(directory) if directory else self._prompts_dir
        if not search_dir.exists():
            logger.warning("Prompt directory does not exist: %s", search_dir)
            return []

        templates: list[PromptTemplate] = []
        for fpath in sorted(search_dir.glob("*.json")):
            try:
                template = self.load_from_file(fpath)
                templates.append(template)
            except PromptLoadError as e:
                logger.warning("Failed to load prompt from %s: %s", fpath, e)

        return templates

    def load_from_string(self, content: str) -> PromptTemplate:
        try:
            data = json.loads(content)
            return PromptTemplate.from_dict(data)
        except json.JSONDecodeError as e:
            raise PromptLoadError(f"Invalid JSON content: {e}")
        except (KeyError, TypeError, ValueError) as e:
            raise PromptLoadError(f"Invalid prompt format: {e}")

    def compute_hash(self, template: PromptTemplate) -> str:
        content = json.dumps(template.to_dict(), sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(content.encode()).hexdigest()

    def save_to_file(self, template: PromptTemplate, file_path: str | Path) -> None:
        fpath = Path(file_path)
        fpath.parent.mkdir(parents=True, exist_ok=True)
        data = template.to_dict()
        fpath.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        mtime = fpath.stat().st_mtime
        self._file_cache[str(fpath)] = (mtime, template)
        logger.info("Prompt saved to %s", fpath)

    def save_to_directory(self, template: PromptTemplate, directory: str | Path | None = None) -> Path:
        target_dir = Path(directory) if directory else self._prompts_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        filename = f"{template.name}.json"
        fpath = target_dir / filename
        self.save_to_file(template, fpath)
        return fpath

    def clear_cache(self) -> None:
        self._file_cache.clear()

    def validate_file_integrity(self, file_path: str | Path) -> dict[str, Any]:
        fpath = Path(file_path)
        if not fpath.exists():
            return {"exists": False, "valid": False, "error": "File not found"}

        try:
            content = fpath.read_text()
            data = json.loads(content)
            template = PromptTemplate.from_dict(data)
            computed_hash = self.compute_hash(template)
            return {
                "exists": True,
                "valid": True,
                "prompt_id": template.prompt_id,
                "hash": computed_hash,
                "size_bytes": len(content),
            }
        except Exception as e:
            return {"exists": True, "valid": False, "error": str(e)}

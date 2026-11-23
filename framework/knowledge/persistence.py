from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path
from typing import Any

from framework.paths import get_knowledge_dir, secure_directory

logger = logging.getLogger(__name__)


class KnowledgePersistence:
    def __init__(self, data_dir: str | Path | None = None):
        self._data_dir = secure_directory(
            data_dir if data_dir is not None else get_knowledge_dir()
        )
        self._version_file = self._data_dir / "version.json"
        self._current_version: int = self._load_version()

    def save(self, collection: str, data: dict[str, Any]) -> None:
        collection_path = self._data_dir / f"{collection}.json"
        staging_path = self._data_dir / f".staging_{collection}.json"

        try:
            staging_path.write_text(json.dumps(data, indent=2, ensure_ascii=False))
            try:
                staging_path.chmod(0o600)
            except OSError:
                pass
            shutil.move(str(staging_path), str(collection_path))
            try:
                collection_path.chmod(0o600)
            except OSError:
                pass
            logger.debug("Saved collection '%s' to %s", collection, collection_path)
        except Exception as e:
            logger.error("Failed to save collection '%s': %s", collection, e)
            if staging_path.exists():
                staging_path.unlink()
            raise

    def load(self, collection: str) -> dict[str, Any]:
        collection_path = self._data_dir / f"{collection}.json"

        if not collection_path.exists():
            logger.debug("Collection '%s' not found, returning empty dict", collection)
            return {}

        try:
            data = json.loads(collection_path.read_text())
            logger.debug("Loaded collection '%s' from %s", collection, collection_path)
            return data
        except json.JSONDecodeError as e:
            logger.error("Failed to parse collection '%s': %s", collection, e)
            return {}
        except Exception as e:
            logger.error("Failed to load collection '%s': %s", collection, e)
            return {}

    def delete(self, collection: str) -> None:
        collection_path = self._data_dir / f"{collection}.json"
        if collection_path.exists():
            collection_path.unlink()
            logger.debug("Deleted collection '%s'", collection)

    def list_collections(self) -> list[str]:
        collections = []
        for path in self._data_dir.glob("*.json"):
            if path.name != "version.json":
                collections.append(path.stem)
        return sorted(collections)

    def get_version(self) -> int:
        return self._current_version

    def increment_version(self) -> int:
        self._current_version += 1
        self._save_version()
        return self._current_version

    def _load_version(self) -> int:
        if not self._version_file.exists():
            return 0
        try:
            data = json.loads(self._version_file.read_text())
            return data.get("version", 0)
        except Exception:
            return 0

    def _save_version(self) -> None:
        try:
            self._version_file.write_text(json.dumps({"version": self._current_version}, indent=2))
        except Exception as e:
            logger.error("Failed to save version: %s", e)

    def export_all(self, export_dir: str | Path) -> None:
        export_path = Path(export_dir)
        export_path.mkdir(parents=True, exist_ok=True)

        for collection in self.list_collections():
            data = self.load(collection)
            export_file = export_path / f"{collection}.json"
            export_file.write_text(json.dumps(data, indent=2, ensure_ascii=False))

        if self._version_file.exists():
            shutil.copy(self._version_file, export_path / "version.json")

        logger.info("Exported all collections to %s", export_path)

    def import_all(self, import_dir: str | Path) -> None:
        import_path = Path(import_dir)

        if not import_path.exists():
            logger.error("Import directory does not exist: %s", import_path)
            return

        for path in import_path.glob("*.json"):
            if path.name == "version.json":
                continue

            collection = path.stem
            try:
                data = json.loads(path.read_text())
                self.save(collection, data)
            except Exception as e:
                logger.error("Failed to import collection '%s': %s", collection, e)

        version_file = import_path / "version.json"
        if version_file.exists():
            try:
                data = json.loads(version_file.read_text())
                self._current_version = data.get("version", 0)
                self._save_version()
            except Exception as e:
                logger.error("Failed to import version: %s", e)

        logger.info("Imported all collections from %s", import_path)

    def get_statistics(self) -> dict[str, Any]:
        stats: dict[str, Any] = {
            "data_dir": str(self._data_dir),
            "version": self._current_version,
            "collections": {},
        }

        collections_stats: dict[str, Any] = {}
        for collection in self.list_collections():
            path = self._data_dir / f"{collection}.json"
            try:
                size = path.stat().st_size
                collections_stats[collection] = {
                    "size_bytes": size,
                }
            except Exception:
                collections_stats[collection] = {"size_bytes": 0}

        stats["collections"] = collections_stats
        return stats

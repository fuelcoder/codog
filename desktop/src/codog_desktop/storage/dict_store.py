"""Persistence and loading for built-in and user custom naming dictionaries."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from ..core.naming import DictionaryData


def _builtin_dictionaries_dir() -> Path:
    """Resolve the bundled shared/dictionaries directory in dev or PyInstaller builds."""
    # PyInstaller frozen bundle
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "dictionaries"
        if bundled.is_dir():
            return bundled

    # Dev monorepo layout: desktop/src/codog_desktop/storage/dict_store.py -> ../../../../shared/dictionaries
    repo_shared = Path(__file__).resolve().parents[4] / "shared" / "dictionaries"
    if repo_shared.is_dir():
        return repo_shared

    # Fallback local data dir inside package
    return Path(__file__).resolve().parent / "dictionaries"


def default_user_data_dir() -> Path:
    """Return OS-appropriate user config/data directory for codog."""
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / "codog"
    elif sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) / "codog" if appdata else Path.home() / ".codog"
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        base = Path(xdg) / "codog" if xdg else Path.home() / ".config" / "codog"
    return base


class DictionaryStore:
    """Loads built-in dictionaries and manages user custom dictionaries."""

    def __init__(
        self,
        *,
        builtin_dir: Path | None = None,
        user_dir: Path | None = None,
    ) -> None:
        self.builtin_dir = builtin_dir or _builtin_dictionaries_dir()
        self.user_dir = (user_dir or default_user_data_dir()) / "dictionaries"

    def _deleted_builtins_path(self) -> Path:
        return self.user_dir / ".deleted_builtins.json"

    def _load_deleted_builtins(self) -> set[str]:
        path = self._deleted_builtins_path()
        if not path.is_file():
            return set()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return {str(x) for x in data}
        except Exception:
            pass
        return set()

    def _save_deleted_builtins(self, deleted: set[str]) -> None:
        self.user_dir.mkdir(parents=True, exist_ok=True)
        self._deleted_builtins_path().write_text(
            json.dumps(sorted(deleted), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def list_dictionaries(self) -> list[DictionaryData]:
        """Return all built-in (with user overrides if edited, minus deleted) + custom dictionaries."""
        items: list[DictionaryData] = []
        builtin_ids: set[str] = set()
        seen_ids: set[str] = set()
        deleted_builtins = self._load_deleted_builtins()

        if self.builtin_dir.is_dir():
            for path in sorted(self.builtin_dir.glob("*.json")):
                base = self._load_json(path, is_builtin=True)
                if base is None:
                    continue
                builtin_ids.add(base.id)
                if base.id in deleted_builtins:
                    continue
                override_path = self.user_dir / f"{base.id}.json"
                if override_path.is_file():
                    overridden = self._load_json(override_path, is_builtin=True)
                    if overridden is not None:
                        base = overridden
                if base.id not in seen_ids:
                    seen_ids.add(base.id)
                    items.append(base)

        if self.user_dir.is_dir():
            for path in sorted(self.user_dir.glob("*.json")):
                if path.name.startswith("."):
                    continue
                loaded = self._load_json(path, is_builtin=False)
                if loaded is not None and loaded.id not in builtin_ids and loaded.id not in seen_ids:
                    seen_ids.add(loaded.id)
                    items.append(loaded)

        return items

    def _write_dictionary(self, dictionary: DictionaryData) -> DictionaryData:
        self.user_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "id": dictionary.id,
            "name": dictionary.name,
            "description": dictionary.description,
            "separator": dictionary.separator or "_",
            "adjectives": list(dictionary.adjectives),
            "nouns": list(dictionary.nouns),
        }
        target = self.user_dir / f"{dictionary.id}.json"
        target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return dictionary

    def add_word(self, dict_id: str, word: str) -> DictionaryData:
        """Add a single word to any built-in or custom dictionary."""
        clean = word.strip()
        if not clean:
            raise ValueError("词条不能为空")
        target = next((d for d in self.list_dictionaries() if d.id == dict_id), None)
        if target is None:
            raise ValueError(f"找不到词库：{dict_id}")
        if clean in target.all_words:
            raise ValueError(f"词条「{clean}」已存在")
        updated = DictionaryData(
            id=target.id,
            name=target.name,
            description=target.description,
            separator=target.separator,
            adjectives=target.adjectives,
            nouns=(*target.nouns, clean),
            is_builtin=target.is_builtin,
        )
        return self._write_dictionary(updated)

    def remove_word(self, dict_id: str, word: str) -> DictionaryData:
        """Remove a single word from any built-in or custom dictionary."""
        target = next((d for d in self.list_dictionaries() if d.id == dict_id), None)
        if target is None:
            raise ValueError(f"找不到词库：{dict_id}")
        new_adjs = tuple(w for w in target.adjectives if w != word)
        new_nouns = tuple(w for w in target.nouns if w != word)
        if not new_adjs and not new_nouns:
            raise ValueError("词库至少需要保留 1 个词条")
        updated = DictionaryData(
            id=target.id,
            name=target.name,
            description=target.description,
            separator=target.separator,
            adjectives=new_adjs,
            nouns=new_nouns,
            is_builtin=target.is_builtin,
        )
        return self._write_dictionary(updated)

    def save_custom_dictionary(
        self,
        *,
        name: str,
        words: list[str],
        description: str = "用户自定义词库",
        separator: str = "_",
        dict_id: str | None = None,
    ) -> DictionaryData:
        """Create or update a custom user dictionary."""
        clean_words = tuple(dict.fromkeys(w.strip() for w in words if w.strip()))
        if not clean_words:
            raise ValueError("词库至少需要包含一个有效词条")

        slug = dict_id or self._slugify(name)
        if not slug.startswith("custom_"):
            slug = f"custom_{slug}"

        self.user_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "id": slug,
            "name": name.strip() or slug,
            "description": description.strip(),
            "separator": separator or "_",
            "adjectives": [],
            "nouns": list(clean_words),
        }
        target = self.user_dir / f"{slug}.json"
        target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

        return DictionaryData(
            id=slug,
            name=payload["name"],
            description=payload["description"],
            separator=payload["separator"],
            adjectives=(),
            nouns=clean_words,
            is_builtin=False,
        )

    def import_dictionary_file(self, path: str | Path, name: str | None = None) -> DictionaryData:
        """Import a .txt (one word per line) or .json dictionary file."""
        src = Path(path)
        if not src.is_file():
            raise FileNotFoundError(f"Dictionary file not found: {src}")

        if src.suffix.lower() == ".json":
            data = json.loads(src.read_text(encoding="utf-8"))
            if isinstance(data, list):
                words = [str(x).strip() for x in data if str(x).strip()]
                return self.save_custom_dictionary(
                    name=name or src.stem,
                    words=words,
                    description=f"导入自 {src.name}",
                )
            if isinstance(data, dict):
                adjs = [str(x).strip() for x in data.get("adjectives", []) if str(x).strip()]
                nouns = [str(x).strip() for x in data.get("nouns", []) if str(x).strip()]
                words_field = [str(x).strip() for x in data.get("words", []) if str(x).strip()]
                if adjs and nouns:
                    slug = f"custom_{self._slugify(name or data.get('name') or src.stem)}"
                    self.user_dir.mkdir(parents=True, exist_ok=True)
                    payload = {
                        "id": slug,
                        "name": (name or data.get("name") or src.stem).strip(),
                        "description": str(data.get("description", f"导入自 {src.name}")),
                        "separator": str(data.get("separator", "_")),
                        "adjectives": adjs,
                        "nouns": nouns,
                    }
                    (self.user_dir / f"{slug}.json").write_text(
                        json.dumps(payload, ensure_ascii=False, indent=2),
                        encoding="utf-8",
                    )
                    return DictionaryData(
                        id=slug,
                        name=payload["name"],
                        description=payload["description"],
                        separator=payload["separator"],
                        adjectives=tuple(adjs),
                        nouns=tuple(nouns),
                        is_builtin=False,
                    )
                combined = adjs + nouns + words_field
                return self.save_custom_dictionary(
                    name=name or str(data.get("name") or src.stem),
                    words=combined,
                    description=str(data.get("description", f"导入自 {src.name}")),
                    separator=str(data.get("separator", "_")),
                )
            raise ValueError("不支持的 JSON 字典格式")

        # Treat as plain text (one word per line, or comma/space separated)
        text = src.read_text(encoding="utf-8")
        words: list[str] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            for token in re.split(r"[,，\t]+", line):
                token = token.strip()
                if token:
                    words.append(token)
        return self.save_custom_dictionary(
            name=name or src.stem,
            words=words,
            description=f"导入自 {src.name}",
        )

    def delete_dictionary(self, dict_id: str) -> bool:
        """Delete any dictionary (both built-in and custom)."""
        target_file = self.user_dir / f"{dict_id}.json"
        removed_file = False
        if target_file.is_file():
            target_file.unlink()
            removed_file = True

        # Check if dict_id belongs to a built-in dictionary; if so, record tombstone
        is_builtin = False
        if self.builtin_dir.is_dir():
            for path in self.builtin_dir.glob("*.json"):
                loaded = self._load_json(path, is_builtin=True)
                if loaded is not None and loaded.id == dict_id:
                    is_builtin = True
                    break

        if is_builtin:
            deleted = self._load_deleted_builtins()
            deleted.add(dict_id)
            self._save_deleted_builtins(deleted)
            return True

        return removed_file

    def delete_custom_dictionary(self, dict_id: str) -> bool:
        """Delete a dictionary by id (kept for backward compatibility)."""
        return self.delete_dictionary(dict_id)

    @staticmethod
    def _slugify(text: str) -> str:
        slug = re.sub(r"[^a-zA-Z0-9_\u4e00-\u9fff]+", "_", text.strip()).strip("_").lower()
        return slug[:40] or "dict"

    @staticmethod
    def _load_json(path: Path, *, is_builtin: bool) -> DictionaryData | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return None
            adjs = tuple(str(x).strip() for x in data.get("adjectives", []) if str(x).strip())
            nouns = tuple(str(x).strip() for x in data.get("nouns", []) if str(x).strip())
            extra = tuple(str(x).strip() for x in data.get("words", []) if str(x).strip())
            if not adjs and not nouns and extra:
                nouns = extra
            if not adjs and not nouns:
                return None
            return DictionaryData(
                id=str(data.get("id") or path.stem),
                name=str(data.get("name") or path.stem),
                description=str(data.get("description") or ""),
                separator=str(data.get("separator") or "_"),
                adjectives=adjs,
                nouns=nouns,
                is_builtin=is_builtin,
            )
        except Exception:
            return None

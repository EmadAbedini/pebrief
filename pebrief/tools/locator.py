from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from pebrief.paths import candidate_tool_dirs, default_rules_dir
from pebrief.util import env_path, is_windows


@dataclass
class ToolStatus:
    name: str
    path: Path | None
    found: bool
    detail: str = ""


class ToolLocator:
    def __init__(
        self,
        tools_dir: Path | None = None,
        floss: Path | None = None,
        diec: Path | None = None,
        capa: Path | None = None,
        capa_rules: Path | None = None,
    ) -> None:
        self.tools_dir = tools_dir
        self._floss = floss
        self._diec = diec
        self._capa = capa
        self._capa_rules = capa_rules

    def floss(self) -> Path | None:
        return self._resolve("floss", self._floss, env="PEBRIEF_FLOSS")

    def diec(self) -> Path | None:
        return self._resolve("diec", self._diec, env="PEBRIEF_DIEC")

    def capa(self) -> Path | None:
        return self._resolve("capa", self._capa, env="PEBRIEF_CAPA")

    def capa_rules(self) -> Path | None:
        if self._capa_rules:
            return self._existing_dir(self._capa_rules)
        env = env_path("PEBRIEF_CAPA_RULES")
        if env:
            found = self._existing_dir(env)
            if found:
                return found
        for directory in self._search_dirs():
            for candidate in (
                directory / "capa-rules",
                directory / "rules",
                directory,
            ):
                found = self._existing_dir(candidate)
                if found:
                    root = self._rules_root(found)
                    if root:
                        return root
        default = default_rules_dir()
        return self._rules_root(default)

    def status(self) -> list[ToolStatus]:
        rows = []
        for name, path in (
            ("floss", self.floss()),
            ("diec", self.diec()),
            ("capa", self.capa()),
            ("capa-rules", self.capa_rules()),
        ):
            rows.append(
                ToolStatus(
                    name=name,
                    path=path,
                    found=path is not None,
                    detail=str(path) if path else "not found",
                )
            )
        return rows

    def _resolve(self, exe: str, override: Path | None, env: str) -> Path | None:
        if override:
            return self._existing_file(override)
        env_value = env_path(env)
        if env_value:
            found = self._existing_file(env_value)
            if found:
                return found
        names = [exe]
        if is_windows():
            names.append(f"{exe}.exe")
        for directory in self._search_dirs():
            if not directory.exists():
                continue
            for name in names:
                direct = directory / name
                if direct.is_file():
                    return direct
                for match in directory.rglob(name):
                    if match.is_file():
                        return match
        for name in names:
            which = shutil.which(name)
            if which:
                return Path(which)
        return None

    def _search_dirs(self) -> list[Path]:
        dirs = []
        if self.tools_dir:
            dirs.append(self.tools_dir)
        dirs.extend(candidate_tool_dirs())
        return dirs

    @staticmethod
    def _existing_file(path: Path) -> Path | None:
        if path.is_file():
            return path
        if is_windows() and path.with_suffix(".exe").is_file():
            return path.with_suffix(".exe")
        return None

    @staticmethod
    def _existing_dir(path: Path) -> Path | None:
        return path if path.is_dir() else None

    @staticmethod
    def _looks_like_capa_rules(path: Path) -> bool:
        if not path.is_dir():
            return False
        if any(path.glob("*.yml")):
            return True
        markers = ("anti-analysis", "host-interaction", "communication", "nursery")
        return any((path / marker).is_dir() for marker in markers) or any(path.rglob("*.yml"))

    @classmethod
    def _rules_root(cls, path: Path | None) -> Path | None:
        if path is None or not path.is_dir():
            return None
        if cls._looks_like_capa_rules(path):
            subdirs = [child for child in path.iterdir() if child.is_dir()]
            if not any(path.glob("*.yml")) and len(subdirs) == 1 and cls._looks_like_capa_rules(subdirs[0]):
                return subdirs[0]
            return path
        return None

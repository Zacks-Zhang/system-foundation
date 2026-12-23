from __future__ import annotations

from functools import lru_cache
from importlib import resources
from typing import Any


def _canonical_relative_path(value: str) -> tuple[str, ...]:
    parts = tuple(value.split("/"))
    if value.startswith("/") or any(part in {"", ".", ".."} for part in parts):
        raise ValueError("generated resource path must be a relative canonical POSIX path")
    return parts


@lru_cache(maxsize=1)
def generated_root() -> Any:
    package = resources.files("foundation_contract")
    package_text = str(package).replace("\\", "/")
    if package_text.endswith("/src/foundation_contract"):
        project_root = package.joinpath("..", "..")
        generated = project_root.joinpath("generated")
        if project_root.joinpath("pyproject.toml").is_file() and generated.is_dir():
            return generated

    packaged = package.joinpath("generated")
    if not packaged.is_dir():
        raise FileNotFoundError(
            "foundation_contract generated resources are missing from the installed distribution"
        )
    return packaged


def generated_file(relative_path: str) -> Any:
    return generated_root().joinpath(*_canonical_relative_path(relative_path))


def catalog_resource(catalog_path: Any | None = None) -> Any:
    return generated_file("catalog.json") if catalog_path is None else catalog_path


def schema_resources(catalog_path: Any | None = None) -> list[Any]:
    root = generated_root() if catalog_path is None else catalog_path.parent
    return sorted(
        (entry for entry in root.joinpath("json-schema").iterdir() if entry.name.endswith(".json")),
        key=lambda entry: entry.name,
    )

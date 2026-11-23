from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ARTIFACT_ENV = {
    "python_wheel": "FC04A_PYTHON_WHEEL",
    "python_sdist": "FC04A_PYTHON_SDIST",
    "typescript_tarball": "FC04A_TS_TARBALL",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> str:
    completed = subprocess.run(command, cwd=cwd, env=env, text=True, capture_output=True)
    if completed.returncode:
        raise RuntimeError(
            f"command exited {completed.returncode}: {' '.join(command)}\n"
            f"stdout: {completed.stdout.strip()}\nstderr: {completed.stderr.strip()}"
        )
    return completed.stdout


def _copy_sources(repository: Path, destination: Path) -> None:
    python = destination / "sdks/python"
    typescript = destination / "sdks/typescript"
    python.mkdir(parents=True)
    typescript.mkdir(parents=True)
    for name in ("pyproject.toml", ".gitignore"):
        source = repository / "sdks/python" / name
        if source.exists():
            shutil.copy2(source, python / name)
    shutil.copytree(repository / "sdks/python/src", python / "src")
    for name in ("package.json", "package-lock.json", "tsconfig.json", "README.md"):
        shutil.copy2(repository / "sdks/typescript" / name, typescript / name)
    for name in ("src", "scripts"):
        shutil.copytree(repository / "sdks/typescript" / name, typescript / name)
    shutil.copytree(repository / "contract/generated", destination / "contract/generated")
    if (repository / ".gitignore").exists():
        shutil.copy2(repository / ".gitignore", destination / ".gitignore")


def artifact_metadata(artifacts: dict[str, object]) -> dict[str, object]:
    result = {}
    for name in ARTIFACT_ENV:
        path = Path(artifacts[name])
        result[name] = {"path": str(path), "sha256": sha256(path), "size": path.stat().st_size}
    return result


def prepare_artifacts(repository: Path) -> dict[str, object]:
    explicit = {name: os.environ.get(variable) for name, variable in ARTIFACT_ENV.items()}
    supplied = [value for value in explicit.values() if value]
    if supplied and len(supplied) != len(ARTIFACT_ENV):
        raise RuntimeError("FC04A_PYTHON_WHEEL, FC04A_PYTHON_SDIST and FC04A_TS_TARBALL must be set together")
    if supplied:
        artifacts: dict[str, object] = {name: str(Path(value).resolve()) for name, value in explicit.items() if value}
        for name in ARTIFACT_ENV:
            if not Path(artifacts[name]).is_file():
                raise RuntimeError(f"artifact does not exist: {artifacts[name]}")
        artifacts.update(
            build={"mode": "explicit", "commands": []},
            typescript_probe=str(repository / "sdks/typescript/dist/conformance.js"),
            typescript_entry=str(repository / "sdks/typescript/dist/index.js"),
        )
        return artifacts

    temporary = Path(tempfile.mkdtemp(prefix="fc04a-build-")).resolve()
    source = temporary / "source"
    distribution = temporary / "dist"
    source.mkdir()
    distribution.mkdir()
    _copy_sources(repository, source)
    env = dict(os.environ)
    env["UV_CACHE_DIR"] = str(temporary / "uv-cache")
    env["npm_config_cache"] = str(temporary / "npm-cache")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    commands = [
        ["uv", "build", "--project", str(source / "sdks/python"), "--out-dir", str(distribution)],
        ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        ["npm", "pack", "--pack-destination", str(distribution)],
    ]
    run(commands[0], cwd=source, env=env)
    run(commands[1], cwd=source / "sdks/typescript", env=env)
    run(commands[2], cwd=source / "sdks/typescript", env=env)
    wheels = list(distribution.glob("*.whl"))
    sdists = list(distribution.glob("foundation_sdk-*.tar.gz"))
    tarballs = list(distribution.glob("foundation-sdk-core-*.tgz"))
    if len(wheels) != 1 or len(sdists) != 1 or len(tarballs) != 1:
        raise RuntimeError("temporary build did not produce exactly one wheel, sdist and npm tarball")
    return {
        "python_wheel": str(wheels[0]),
        "python_sdist": str(sdists[0]),
        "typescript_tarball": str(tarballs[0]),
        "build": {
            "mode": "rebuilt",
            "directory": str(temporary),
            "commands": [" ".join(command) for command in commands],
        },
        "typescript_probe": str(source / "sdks/typescript/dist/conformance.js"),
        "typescript_entry": str(source / "sdks/typescript/dist/index.js"),
    }

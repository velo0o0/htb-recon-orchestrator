import shutil
import subprocess
from datetime import datetime
from pathlib import Path


class ToolError(RuntimeError):
    pass


def require_tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise ToolError(f"No se encontró '{name}'. Instálalo y asegúrate de que esté en PATH.")
    return path


def run_tool(arguments: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            arguments,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"No se pudo iniciar la herramienta: {arguments[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(
            f"La herramienta superó el límite de {timeout_seconds} segundos: {arguments[0]}"
        ) from exc

    if result.returncode != 0:
        details = result.stderr.strip() or result.stdout.strip() or "sin detalles"
        raise ToolError(f"{arguments[0]} terminó con código {result.returncode}: {details}")

    return result


def ensure_new_run_directory(parent: Path, target: str) -> Path:
    parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    run_directory = parent / f"{target}-{timestamp}"
    suffix = 1
    while run_directory.exists():
        run_directory = parent / f"{target}-{timestamp}-{suffix}"
        suffix += 1
    run_directory.mkdir()
    return run_directory

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .nmap import find_web_endpoints, parse_nmap_xml
from .process import ToolError, ensure_new_run_directory, require_tool, run_tool
from .report import write_report
from .scope import validate_target


def _confirm_target(target: str) -> bool:
    print(f"Objetivo: {target}")
    print("Confirma que este host pertenece a un laboratorio autorizado.")
    try:
        confirmation = input(f"Escribe exactamente '{target}' para continuar: ").strip()
    except EOFError:
        return False
    return confirmation == target


def _confirm_web_scan(url: str) -> bool:
    try:
        answer = input(f"¿Ejecutar Gobuster contra {url}? [s/N] ").strip().lower()
    except EOFError:
        return False
    return answer in {"s", "si", "sí"}


def _write_manifest(path: Path, manifest: dict) -> None:
    path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _run_recorded_tool(
    arguments: list[str],
    timeout_seconds: int,
    manifest: dict,
    manifest_path: Path,
) -> None:
    record = {
        "tool": Path(arguments[0]).name,
        "arguments": arguments[1:],
        "started_at": datetime.now(timezone.utc).isoformat(),
        "timeout_seconds": timeout_seconds,
    }
    try:
        run_tool(arguments, timeout_seconds)
    except ToolError as exc:
        record["status"] = "failed"
        record["error"] = str(exc)
        record["completed_at"] = datetime.now(timezone.utc).isoformat()
        manifest["steps"].append(record)
        _write_manifest(manifest_path, manifest)
        raise

    record["status"] = "completed"
    record["completed_at"] = datetime.now(timezone.utc).isoformat()
    manifest["steps"].append(record)
    _write_manifest(manifest_path, manifest)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lab-recon",
        description="Ejecuta reconocimiento acotado en un laboratorio autorizado.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    start = subparsers.add_parser("start", help="Inicia una ejecución para un único host.")
    start.add_argument("--target", required=True, help="Dirección IPv4 privada del laboratorio.")
    start.add_argument(
        "--wordlist",
        type=Path,
        help="Wordlist local para Gobuster; se valida solo si se aprueba una etapa web.",
    )
    start.add_argument("--output", type=Path, default=Path("runs"), help="Directorio de resultados.")
    return parser


def _run_start(args: argparse.Namespace) -> int:
    try:
        target = validate_target(args.target)
        nmap_path = require_tool("nmap")
    except (ValueError, ToolError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not _confirm_target(target):
        print("Ejecución cancelada: no se confirmó el objetivo.", file=sys.stderr)
        return 2

    try:
        run_directory = ensure_new_run_directory(args.output, target)
        manifest_path = run_directory / "run.json"
        manifest = {
            "target": target,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "steps": [],
        }
        _write_manifest(manifest_path, manifest)
        nmap_xml = run_directory / "nmap.xml"
        print(f"Ejecutando Nmap para {target}...")
        _run_recorded_tool(
            [nmap_path, "-sV", "-oX", str(nmap_xml), target],
            timeout_seconds=900,
            manifest=manifest,
            manifest_path=manifest_path,
        )
        findings = parse_nmap_xml(nmap_xml)
        endpoints = find_web_endpoints(target, findings)

        gobuster_outputs = []
        if endpoints:
            print("Servicios web detectados:")
            for endpoint in endpoints:
                print(f"  {endpoint.url}")

            gobuster_path = None
            for endpoint in endpoints:
                if not _confirm_web_scan(endpoint.url):
                    continue
                if args.wordlist is None or not args.wordlist.is_file():
                    print(
                        "Gobuster omitido: proporciona una wordlist local existente con --wordlist.",
                        file=sys.stderr,
                    )
                    break
                try:
                    gobuster_path = gobuster_path or require_tool("gobuster")
                except ToolError as exc:
                    print(f"Gobuster omitido: {exc}", file=sys.stderr)
                    break

                output_path = run_directory / f"gobuster-{endpoint.port}.txt"
                print(f"Ejecutando Gobuster contra {endpoint.url}...")
                _run_recorded_tool(
                    [
                        gobuster_path,
                        "dir",
                        "--url",
                        endpoint.url,
                        "--wordlist",
                        str(args.wordlist.resolve()),
                        "--output",
                        str(output_path),
                        "--no-error",
                    ],
                    timeout_seconds=900,
                    manifest=manifest,
                    manifest_path=manifest_path,
                )
                gobuster_outputs.append(output_path)

        report_path = run_directory / "report.md"
        write_report(report_path, target, findings, endpoints, gobuster_outputs)
        print(f"Resultados guardados en: {run_directory.resolve()}")
        print(f"Informe: {report_path.resolve()}")
        return 0
    except (OSError, ToolError, ValueError) as exc:
        print(f"Error durante la ejecución: {exc}", file=sys.stderr)
        return 1


def main() -> None:
    args = _build_parser().parse_args()
    if args.command == "start":
        raise SystemExit(_run_start(args))


if __name__ == "__main__":
    main()

from pathlib import Path

from .nmap import PortFinding, WebEndpoint


def write_report(
    path: Path,
    target: str,
    findings: list[PortFinding],
    endpoints: list[WebEndpoint],
    gobuster_outputs: list[Path],
) -> None:
    lines = [
        "# Informe de reconocimiento",
        "",
        f"- Objetivo: `{target}`",
        "- Alcance: un único host de laboratorio",
        "",
        "## Puertos y servicios",
        "",
        "| Puerto | Protocolo | Estado | Servicio | Producto | Versión |",
        "| ---: | --- | --- | --- | --- | --- |",
    ]

    if findings:
        for item in findings:
            lines.append(
                f"| {item.port} | {item.protocol} | {item.state} | "
                f"{item.service} | {item.product or '-'} | {item.version or '-'} |"
            )
    else:
        lines.append("| - | - | - | No se encontraron puertos | - | - |")

    lines.extend(["", "## Servicios web detectados", ""])
    if endpoints:
        lines.extend(f"- `{endpoint.url}`" for endpoint in endpoints)
    else:
        lines.append("No se identificaron servicios web.")

    lines.extend(["", "## Resultados de Gobuster", ""])
    if gobuster_outputs:
        lines.extend(f"- `{output.name}`" for output in gobuster_outputs)
    else:
        lines.append("No se ejecutó Gobuster.")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

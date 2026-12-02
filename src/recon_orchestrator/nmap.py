import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PortFinding:
    port: int
    protocol: str
    service: str
    product: str
    version: str
    state: str


@dataclass(frozen=True)
class WebEndpoint:
    url: str
    port: int


def parse_nmap_xml(path: Path) -> list[PortFinding]:
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as exc:
        raise ValueError(f"No se pudo leer el XML de Nmap: {exc}") from exc

    findings = []
    for port_node in root.findall(".//port"):
        state_node = port_node.find("state")
        service_node = port_node.find("service")
        if state_node is None:
            continue

        findings.append(
            PortFinding(
                port=int(port_node.attrib["portid"]),
                protocol=port_node.attrib.get("protocol", "unknown"),
                service=service_node.attrib.get("name", "unknown") if service_node is not None else "unknown",
                product=service_node.attrib.get("product", "") if service_node is not None else "",
                version=service_node.attrib.get("version", "") if service_node is not None else "",
                state=state_node.attrib.get("state", "unknown"),
            )
        )
    return findings


def find_web_endpoints(target: str, findings: list[PortFinding]) -> list[WebEndpoint]:
    endpoints = []
    for finding in findings:
        service = finding.service.lower()
        if "http" not in service and finding.port not in {
            80,
            443,
            3000,
            5000,
            8000,
            8080,
            8443,
            8888,
        }:
            continue
        if finding.state != "open" or finding.protocol != "tcp":
            continue

        scheme = "https" if finding.port in {443, 8443} or service.startswith("https") else "http"
        endpoints.append(WebEndpoint(url=f"{scheme}://{target}:{finding.port}/", port=finding.port))
    return endpoints

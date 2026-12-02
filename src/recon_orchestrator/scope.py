import ipaddress


LAB_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def validate_target(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("El objetivo debe ser una dirección IPv4 individual.") from exc

    if address.version != 4:
        raise ValueError("Solo se admite IPv4 en esta versión.")
    if not any(address in network for network in LAB_NETWORKS):
        raise ValueError("El objetivo debe estar en una red privada o loopback de laboratorio.")

    return str(address)

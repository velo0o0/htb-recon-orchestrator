# Lab Recon

CLI para ejecutar etapas acotadas de reconocimiento en laboratorios autorizados.
La primera versión acepta un único IPv4 privado o loopback por ejecución; no admite
dominios, IPv6 ni rangos/CIDR. Antes de empezar, solicita confirmar el objetivo
escribiendo su dirección IP exacta.

## Requisitos

- Python 3.11+
- Nmap
- Gobuster (opcional; se ofrece solo si Nmap identifica servicios web)
- Una wordlist local para la etapa de Gobuster

Las herramientas externas deben instalarse y configurarse por separado. La aplicación
no las instala ni cambia la configuración de red.

## Instalación

```text
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

En Windows, activa el entorno con `.venv\Scripts\Activate.ps1`. Para usarlo con HTB,
ejecuta la CLI en Linux o WSL donde esté conectada la VPN del laboratorio.

## Uso

```text
lab-recon start --target 10.10.10.10 --wordlist /ruta/a/wordlist.txt
```

La aplicación pide escribir el objetivo exactamente antes de ejecutar Nmap. Después
de mostrar los servicios web detectados, pide una confirmación separada antes de
ejecutar Gobuster contra cada URL. Los resultados se guardan en una nueva carpeta bajo
`runs/`: XML de Nmap, salida de Gobuster cuando corresponda, un manifiesto JSON con
las etapas y sus tiempos, y un informe Markdown.

No uses la herramienta fuera de sistemas propios o laboratorios donde tengas
autorización explícita. Los archivos de resultados pueden contener información
operativa; guárdalos de forma apropiada.

## Pruebas

```text
python -m unittest discover -s tests -v
```


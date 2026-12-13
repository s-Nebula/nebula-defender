# Cambios

## 0.1.0 — 2026-12-13

Primer prototipo. `.exe` para Windows en el release v0.1.0.

- `nebula-defender escanear`: memoria privada ejecutable, PE/ELF cargados en memoria (también con la cabecera borrada), process hollowing, imagen sustituida, hilos sin módulo, AMSI/ETW parcheados; en Linux memfd, binarios borrados y LD_PRELOAD.
- Reglas YARA opcionales sobre las regiones sospechosas (Meterpreter, Cobalt Strike, Mimikatz, Sliver, shellcode x64).
- Menos ruido: procesos con JIT y regiones idénticas repetidas bajan de gravedad.
- `--json`, `--volcar`, `--pid`, `--minima`, `--reglas`.
- `nebula-defender simular`: proceso de prueba inofensivo para comprobar la detección.
- Probado en Windows 11 (26H2) y Kali Linux.

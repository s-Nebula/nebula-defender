# Nebula Defender

Busca **código inyectado en la memoria RAM** de Windows y Linux: shellcode, implantes de mando y control, programas cargados a mano en memoria, *process hollowing* y AMSI parcheado. Es lo que un antivirus tradicional no ve, porque nada de eso toca el disco.

Hecho por [Nebula Auditor](https://vestasecurity.date/aplicaciones/nebula-defender/) (FORBIDDEN S.A.S., Colombia). Código abierto bajo GPL-3.0.

> **Prototipo (0.1).** Nebula Defender es un escáner que se ejecuta cuando tú quieres. No es un antivirus residente, no bloquea nada y no reemplaza a Microsoft Defender ni a tu EDR. Úsalo como segunda opinión: «¿hay algo raro en la memoria de este equipo ahora mismo?».

## Qué detecta

| Señal | Gravedad | ATT&CK |
|---|---|---|
| Programa PE (o ELF) completo cargado en memoria que no viene de ningún archivo, aunque le hayan borrado la cabecera «MZ» | crítica | T1620 |
| *Process hollowing*: la imagen del proceso según el PEB no es la de ningún archivo | crítica | T1055.012 |
| La imagen en memoria es de otro archivo distinto al del proceso (doppelgänging, herpaderping, ghosting) | alta | T1055.013 |
| Memoria privada ejecutable, sobre todo si además es escribible (RWX) | alta / media | T1055 |
| Hilos que arrancan en memoria sin archivo detrás | alta | T1055 |
| AMSI o ETW parcheados en memoria (`AmsiScanBuffer`, `EtwEventWrite`…) | alta | T1562.001 |
| Linux: programa que corre desde `memfd`, binario borrado mientras corre, `LD_PRELOAD` | alta / media | T1620, T1574.006 |
| Reglas YARA (Meterpreter, Cobalt Strike, Mimikatz, Sliver, shellcode típico) sobre las regiones sospechosas | según la regla | — |

Para no llenar el informe de ruido, baja la gravedad cuando el proceso tiene un compilador JIT (navegadores, .NET, Java, Node, PowerShell) o cuando la misma región se repite idéntica muchas veces (trampolines del sistema). Un hilo vivo dentro de una región sospechosa la sube.

## Cómo funciona

Todo ocurre en modo usuario y **solo lee**. No instala drivers, no cierra procesos, no modifica memoria ni envía nada a internet.

- **Windows:** recorre los procesos con `CreateToolhelp32Snapshot`, mapea su memoria con `VirtualQueryEx`, lee lo necesario con `ReadProcessMemory`, consulta el PEB y el arranque de cada hilo con `NtQueryInformationProcess`/`NtQueryInformationThread`, y compara `amsi.dll`/`ntdll.dll` de cada proceso con la copia limpia del suyo. Pide `SeDebugPrivilege` para poder leer servicios.
- **Linux:** lee `/proc/<pid>/maps`, `/proc/<pid>/mem`, `/proc/<pid>/exe` y `/proc/<pid>/environ`.

Sin dependencias: Python 3.10 o superior y `ctypes`. YARA es opcional.

## Instalación

### Windows 10/11 (64 bits): `.exe`

Descarga **[Nebula-Defender-0.1.0-Windows.zip](https://github.com/s-Nebula/nebula-defender/releases/download/v0.1.0/Nebula-Defender-0.1.0-Windows.zip)** (9,2 MB) desde la [página del release](https://github.com/s-Nebula/nebula-defender/releases/tag/v0.1.0). No necesita Python y trae las reglas YARA.

SHA-256: `0ec49221ec45f64cb0c7b044a4c25b2a4fa8e80b2565d15ee3091b4d901d198a`

Para comprobar la descarga en PowerShell:

```powershell
(Get-FileHash .\Nebula-Defender-0.1.0-Windows.zip -Algorithm SHA256).Hash
```

Descomprime la carpeta, abre PowerShell **como administrador** dentro de ella y usa `.\nebula-defender.exe` en lugar de `nebula-defender` en los ejemplos de abajo. Es una herramienta de terminal: con doble clic se abre y se cierra.

> El `.exe` todavía no está firmado digitalmente, así que Windows SmartScreen puede advertir al abrirlo. Si prefieres no usarlo, instala desde el código con pip.

### Linux, o Windows con Python 3.10+

```bash
pip install "nebula-defender[yara] @ git+https://github.com/s-Nebula/nebula-defender"
```

Sin YARA: `pip install git+https://github.com/s-Nebula/nebula-defender`.

### Compilar el `.exe` tú mismo

En Windows, con el paquete instalado (`pip install .[yara] pyinstaller`), desde `empaquetado/windows/`:

```powershell
python -m PyInstaller --noconfirm --clean nebula-defender.spec
```

El resultado queda en `dist/nebula-defender/`.

## Uso

Abre la terminal **como administrador** (en Linux, con `sudo`). Sin esos permisos solo se revisan tus propios procesos.

```bash
nebula-defender escanear                      # todos los procesos, muestra de gravedad media hacia arriba
nebula-defender escanear --minima info        # todo, incluido lo que casi seguro es normal
nebula-defender escanear --pid 4120           # un solo proceso
nebula-defender escanear --json informe.json  # informe para guardar o importar en otra herramienta
nebula-defender escanear --volcar volcados/   # copia a disco las regiones altas o críticas para analizarlas
nebula-defender escanear --reglas mis-reglas/ # tus propias reglas YARA
nebula-defender reglas                        # comprueba las reglas incluidas
```

Código de salida: `0` si no hay nada alto ni crítico, `2` si lo hay. Sirve para scripts y tareas programadas.

### Comprobar que detecta

```bash
nebula-defender simular            # en una terminal: deja un proceso de prueba inofensivo
nebula-defender escanear --pid <PID que muestra el simulador>
```

El simulador hace, **dentro de su propio proceso**, lo mismo que deja un implante: una región RWX con una cabecera PE falsa y un hilo que arranca en memoria privada. Ese «código» solo llama a `Sleep`. No toca otros procesos ni el disco. Lleva el marcador `NEBULA-DEFENDER-PRUEBA-INOFENSIVA` para la regla YARA de prueba: es el equivalente en memoria del archivo EICAR.

## Qué hacer si aparece algo

1. **No reinicies ni apagues el equipo.** La memoria se pierde y con ella la evidencia.
2. Repite el escaneo con `--volcar` y `--json` para guardar la evidencia.
3. Aísla el equipo de la red si el hallazgo es crítico.
4. Revisa el proceso: ¿qué es?, ¿quién lo lanzó?, ¿está firmado? Un hallazgo es una señal, no una condena.
5. Si necesitas ayuda, escríbenos: nebulagnu@proton.me.

## Limitaciones conocidas

- Los procesos protegidos por el kernel (PPL: `lsass` con RunAsPPL, el propio Defender, `csrss`…) no se pueden leer desde modo usuario. Aparecen como «sin acceso».
- En procesos de 32 bits (WOW64) se revisa la memoria y los hilos, pero no el *hollowing* ni los parches de AMSI/ETW.
- Un rootkit de kernel puede esconderse de cualquier herramienta de modo usuario, incluida esta.
- Las reglas YARA solo se aplican a regiones ya sospechosas, para que el escaneo dure segundos.
- La detección de AMSI/ETW parcheados compara con la copia de nuestro propio proceso. Si un producto de seguridad modifica esas funciones en todos los procesos por igual, no se marca.

## Hoja de ruta

- Firma digital del `.exe` de Windows y paquete para Linux.
- Comparar la sección de código de cada módulo con su archivo en disco (*module stomping*).
- Pilas de llamadas de los hilos (*return addresses* fuera de módulos).
- Importar el informe JSON en NEBULA AUDITOR como hallazgos del encargo.

## Pruebas

```bash
PYTHONPATH=src python -m unittest discover -s tests
```

## Legal

Úsalo solo en equipos propios o en los que tengas autorización. Al usarlo aceptas los [Términos de uso](https://vestasecurity.date/aplicaciones/nebula-defender/terminos/) y la [Política de privacidad](https://vestasecurity.date/aplicaciones/nebula-defender/privacidad/). Vulnerabilidades en la propia herramienta: ver [SECURITY.md](SECURITY.md).

Copyright © 2026 FORBIDDEN S.A.S. Este programa es software libre: puedes redistribuirlo o modificarlo bajo los términos de la Licencia Pública General de GNU, versión 3 o (a tu elección) cualquier versión posterior. Se distribuye **sin ninguna garantía**. Ver [LICENSE](LICENSE).

«Microsoft Defender», «Windows» y demás marcas citadas pertenecen a sus dueños. Nebula Defender no está afiliado a Microsoft.

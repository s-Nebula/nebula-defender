# Nebula Defender

Busca **código inyectado en la memoria RAM** de Windows y Linux: shellcode, implantes de mando y control, programas cargados a mano en memoria, *process hollowing* y AMSI parcheado. Es lo que un antivirus tradicional no ve, porque nada de eso toca el disco.

Hecho por [Nebula Auditor](https://vestasecurity.date/aplicaciones/nebula-defender/) (FORBIDDEN S.A.S., Colombia). Código abierto bajo GPL-3.0.

> **Prototipo (0.2).** Nebula Defender es un escáner que se ejecuta cuando tú quieres. No es un antivirus residente, no bloquea nada y no reemplaza a Microsoft Defender ni a tu EDR. Úsalo como segunda opinión: «¿hay algo raro en la memoria de este equipo ahora mismo?».

## Qué detecta

| Señal | Gravedad | ATT&CK |
|---|---|---|
| Programa PE (o ELF) completo cargado en memoria que no viene de ningún archivo, aunque le hayan borrado la cabecera «MZ» | crítica | T1620 |
| *Process hollowing*: la imagen del proceso según el PEB no es la de ningún archivo | crítica | T1055.012 |
| La imagen en memoria es de otro archivo distinto al del proceso (doppelgänging, herpaderping, ghosting) | alta | T1055.013 |
| Memoria privada ejecutable, sobre todo si además es escribible (RWX) | media / baja | T1055 |
| Hilos que arrancan en memoria sin archivo detrás | alta | T1055 |
| AMSI o ETW parcheados en memoria (`AmsiScanBuffer`, `EtwEventWrite`…) | alta | T1562.001 |
| Linux: programa que corre desde `memfd`, binario borrado mientras corre, `LD_PRELOAD` | alta / media | T1620, T1574.006 |
| Reglas YARA (Meterpreter, Cobalt Strike, Mimikatz, Sliver, shellcode típico) sobre las regiones sospechosas, o sobre toda la memoria privada en la revisión a fondo | según la regla | — |

Para no llenar el informe de ruido, una región ejecutable sin archivo **por sí sola** es una señal débil: en Windows la generan muchos procesos legítimos (los efectos de audio de `audiodg`, apps del sistema como `RuntimeBroker` o `LockApp`, y los compiladores JIT), así que no pasa de gravedad media y nunca dispara por sí misma la alerta de «posible ataque». Lo que eleva la gravedad es la corroboración: una cabecera PE (crítica), **un hilo vivo que arranca dentro de esa región** (la sube a alta, o a crítica si además es RWX) o una firma YARA. Además baja aún más cuando el proceso tiene un compilador JIT (navegadores, .NET, Java, Node, PowerShell) o cuando la misma región se repite idéntica muchas veces (trampolines del sistema).

## Cómo funciona

Todo ocurre en modo usuario y **solo lee**. No instala drivers, no cierra procesos, no modifica memoria y no envía a internet nada de lo que revisa o encuentra; la única conexión es la búsqueda de actualizaciones de la ventana, que se puede desactivar.

- **Windows:** recorre los procesos con `CreateToolhelp32Snapshot`, mapea su memoria con `VirtualQueryEx`, lee lo necesario con `ReadProcessMemory`, consulta el PEB y el arranque de cada hilo con `NtQueryInformationProcess`/`NtQueryInformationThread`, y compara `amsi.dll`/`ntdll.dll` de cada proceso con la copia limpia del suyo. Pide `SeDebugPrivilege` para poder leer servicios.
- **Linux:** lee `/proc/<pid>/maps`, `/proc/<pid>/mem`, `/proc/<pid>/exe` y `/proc/<pid>/environ`.

Sin dependencias: Python 3.10 o superior y `ctypes`. YARA es opcional.

## Instalación

### Windows 10/11 (64 bits): instalador

**[⬇ Descargar Nebula-Defender-0.2.0-Instalador.exe](https://github.com/s-Nebula/nebula-defender/releases/download/v0.2.0/Nebula-Defender-0.2.0-Instalador.exe)** (12,3 MB) · [notas de la versión](https://github.com/s-Nebula/nebula-defender/releases/tag/v0.2.0) · [página de la app](https://vestasecurity.date/aplicaciones/nebula-defender/)

SHA-256: `3dc609b329c86446d1b3f9f533c53eef6c838ddfc84d3e0471b984c3658710b4`

Ábrelo y sigue los pasos. Crea el acceso «Nebula Defender» en el menú Inicio y en el Escritorio. Al abrirlo, Windows pide permiso de administrador: sin él solo se pueden revisar tus propios programas.

La ventana tiene dos botones: **Revisar mi equipo** (rápida o a fondo) y **Probar que funciona**, que lanza el simulador inofensivo y comprueba que lo detecta. Los resultados se explican en lenguaje sencillo, con qué hacer en cada caso; los detalles técnicos están plegados debajo.

Necesita Microsoft Edge WebView2, que ya viene en Windows 11 y en casi todos los Windows 10 al día. Si falta, el instalador avisa y abre la página de descarga.

**Actualizaciones.** Al abrirse, la ventana consulta si hay una versión nueva (una petición a `vestasecurity.date` que no envía datos del equipo). Si la hay, la descarga del release de GitHub, comprueba su huella SHA-256 contra la publicada en la web y avisa con una notificación; «Instalar ahora» la instala y vuelve a abrir el programa. Se desactiva en «Acerca de».

La herramienta de terminal también queda instalada: `C:\Program Files\Nebula Defender\nebula-defender.exe`.

> El instalador todavía no está firmado digitalmente, así que Windows SmartScreen puede advertir al abrirlo («Más información» → «Ejecutar de todas formas»). Antes de abrirlo puedes comprobar que es el original: en PowerShell, `Get-FileHash .\Nebula-Defender-0.2.0-Instalador.exe` debe mostrar la huella SHA-256 de arriba.

La versión 0.1.0 (solo terminal, en zip) sigue en su [release](https://github.com/s-Nebula/nebula-defender/releases/tag/v0.1.0).

### Linux, o Windows con Python 3.10+

```bash
pip install "nebula-defender[yara] @ git+https://github.com/s-Nebula/nebula-defender"
```

Sin YARA: `pip install git+https://github.com/s-Nebula/nebula-defender`.

### Compilar el instalador tú mismo

En Windows, con el paquete instalado (`pip install .[yara,gui] pyinstaller`) e [Inno Setup 6](https://jrsoftware.org/isinfo.php), desde `empaquetado/windows/` (copia ahí `LICENSE` como `LICENSE.txt`):

```powershell
python -m PyInstaller --noconfirm --clean nebula-defender.spec
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" instalador.iss
```

Los ejecutables quedan en `dist/NebulaDefender/` y el instalador en `salida/`.

## Uso

Abre la terminal **como administrador** (en Linux, con `sudo`). Sin esos permisos solo se revisan tus propios procesos.

```bash
nebula-defender escanear                      # todos los procesos, muestra de gravedad media hacia arriba
nebula-defender escanear --minima info        # todo, incluido lo que casi seguro es normal
nebula-defender escanear --pid 4120           # un solo proceso
nebula-defender escanear --json informe.json  # informe para guardar o importar en otra herramienta
nebula-defender escanear --volcar volcados/   # copia a disco las regiones altas o críticas para analizarlas
nebula-defender escanear --reglas mis-reglas/ # tus propias reglas YARA
nebula-defender escanear --profundo           # YARA en toda la memoria privada (Windows)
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

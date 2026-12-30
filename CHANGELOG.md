# Cambios

## 0.2.1 — 2026-12-30

Menos falsos positivos y arranque más estable de la ventana.

- **Menos ruido en memoria ejecutable.** Una región ejecutable sin archivo detrás, por sí sola, ya no se marca como «alta» ni dispara la alerta de «posible ataque»: queda en «media» (privada RWX) o «baja» (solo ejecutable, o memoria compartida). En Windows esa señal la generan muchos procesos legítimos (`audiodg` con sus efectos de audio, apps UWP como `RuntimeBroker`/`LockApp`, compiladores JIT).
- La gravedad sube solo con **corroboración**: cabecera PE (crítica), un hilo vivo que arranca dentro de la región (alta, o crítica si es RWX) o una firma YARA. Un implante real con hilo inyectado sigue saliendo como crítico; una máquina sana deja de reportar «ataque».
- **Arranque de la ventana más rápido y estable.** Se dejó de abrir WebView2 en modo privado (que creaba y destruía un perfil temporal en cada apertura) y ahora usa un perfil persistente propio en `%LOCALAPPDATA%\NebulaDefender\webview`, con el backend Edge WebView2 fijado. El arranque pasa a ser constante y se evita la rotación de perfil que, con la app elevada, causaba cuelgues intermitentes al iniciar.

## 0.2.0 — 2026-12-13

Versión para usuarios normales en Windows.

- **Ventana** (`NebulaDefender.exe`, pywebview + Edge WebView2): revisión rápida o a fondo, barra de progreso con el programa que se revisa, cancelar, resultados en lenguaje sencillo con «qué hacer», detalles técnicos plegados, historial local e informe HTML para guardar.
- **«Probar que funciona»**: lanza el simulador inofensivo, lo revisa y muestra «Prueba superada».
- **Instalador** (`Nebula-Defender-0.2.0-Instalador.exe`, Inno Setup): en español, menú Inicio, acceso en el Escritorio, desinstalador, comprueba WebView2 y pide permisos de administrador.
- **Revisión a fondo** (`--profundo` en la terminal): reglas YARA en toda la memoria privada legible; si la firma está en memoria de datos (no de código) baja de gravedad.
- El escaneo informa el progreso y se puede cancelar; no revisa los procesos hijos de la propia ventana.
- `nebula-defender.exe` (terminal) sigue incluido para usuarios avanzados.
- **Actualizaciones automáticas**: al abrirse consulta `vestasecurity.date/aplicaciones/nebula-defender/actualizacion.json`; si hay versión nueva la descarga en segundo plano (solo desde el release de GitHub, con huella SHA-256 verificada), muestra el aviso en la ventana y una notificación de Windows, y se instala con «Instalar ahora» sin perder el historial. Se puede desactivar en «Acerca de».

## 0.1.0 — 2026-12-13

Primer prototipo. `.exe` para Windows en el release v0.1.0.

- `nebula-defender escanear`: memoria privada ejecutable, PE/ELF cargados en memoria (también con la cabecera borrada), process hollowing, imagen sustituida, hilos sin módulo, AMSI/ETW parcheados; en Linux memfd, binarios borrados y LD_PRELOAD.
- Reglas YARA opcionales sobre las regiones sospechosas (Meterpreter, Cobalt Strike, Mimikatz, Sliver, shellcode x64).
- Menos ruido: procesos con JIT y regiones idénticas repetidas bajan de gravedad.
- `--json`, `--volcar`, `--pid`, `--minima`, `--reglas`.
- `nebula-defender simular`: proceso de prueba inofensivo para comprobar la detección.
- Probado en Windows 11 (26H2) y Kali Linux.

<div align="center">

<img src="assets/banner.png" alt="Nesasio Banner" width="520" />

# Nesasio
### Auditoría de Windows, Gobierno de Servicios, Rendimiento y Control de Privacidad

[![Python](assets/badges/python.svg)](https://www.python.org/)
[![Windows](assets/badges/windows.svg)](https://microsoft.com)
[![Deps](assets/badges/deps.svg)](#)
[![Engine](assets/badges/api.svg)](#)
[![Privacy](assets/badges/privacy.svg)](PRIVACY.md)
[![License](assets/badges/license.svg)](LICENSE)
[![Cost](assets/badges/cost.svg)](LICENSE)

<br/>

> **Nesasio** es una suite nativa, ligera y estrictamente local para el análisis en tiempo real de Windows 10/11, control de servicios y políticas, gestión de rendimiento, privacidad, red, discos y software, sin dependencias externas, sin binarios sin firma y sin telemetría (*100 % Local / Zero-Telemetry*).

</div>

---

## Comparativa de Características

| Funcionalidad / Aspecto Clave | Nesasio | Scripts de debloat / Suites genéricas |
| :--- | :---: | :---: |
| **Auditoría continua cada 1s vía API Win32 nativa (`EnumServicesStatusExW` / Toolhelp32)** | Sí | No |
| **Doble Modo Guardián en vivo (re-bloqueo automático de servicios, procesos y tweaks)** | Sí | No |
| **Bloqueo de plantillas per-user (`_xxxxx`), limpieza de `TriggerInfo` y detección de `NOT_STOPPABLE`** | Sí | No |
| **Escalado automático a `NT AUTHORITY\SYSTEM` para políticas protegidas del Registro** | Sí | No |
| **Control de procesos: ProBalance, afinidad/prioridad persistente y App Sleep (`NtSuspendProcess`)** | Sí | De pago |
| **Game Booster automático con detección de librerías de Steam (`libraryfolders.vdf`)** | Sí | Parcial / De pago |
| **Monitor de Identificadores (Handles/RAM) y rescate instantáneo de `explorer.exe`** | Sí | No |
| **Perfiles de red (`Máximo / Eco / Mínimo`) y bloqueo de salida en Windows Firewall en 1 clic** | Sí | No |
| **Salud de discos (SMART / desgaste SSD / temperatura) y actualización de drivers (WU + Winget/Choco)** | Sí | De pago |
| **Desinstalador Appx/OneDrive + Win32 con escáner de restos y actualizador masivo Winget** | Sí | Parcial / De pago |
| **Limpieza automática cada `N` días, archivos grandes, duplicados SHA-256 y limpieza WinSxS (DISM)** | Sí | De pago |
| **Post-Update Auto-Reapply (`SYSTEM`) tras actualizaciones acumulativas de Windows** | Sí | No |
| **Código fuente 100 % abierto, auditable, sin anuncios y sin telemetría ni entrenamiento de IA** | Sí | No |

---

## Impacto Estimado en el Sistema

Los resultados siguientes representan rangos orientativos habituales en una instalación estándar de Windows 10/11. **Dependiendo de tu hardware, versión de Windows, drivers y programas instalados, la mejora real puede ser mayor o menor**:

| Métrica | Qué puedes esperar habitualmente | Notas técnicas |
| :--- | :--- | :--- |
| **Servicios y procesos en segundo plano** | **45 a 75 menos** (catálogo base de 119 servicios + *Detectar activos*, protegiendo 62 servicios críticos) | Reduce la carga residente sin comprometer el núcleo del sistema. |
| **RAM libre en reposo** | **+0,8 GB a +2,5 GB** | Especialmente notable en equipos con 8–16 GB de RAM al eliminar Widgets/WebView2, OneDrive, bloatware y servicios innecesarios. |
| **CPU en reposo** | De **3–8 % con picos** a **0–1 % estable** | Menos interrupciones por telemetría, indexación, tareas programadas y procesos ocultos. |
| **Identificadores (Handles)** | **−25 % a −45 %** | Menor presión en el kernel y mayor estabilidad del escritorio tras sesiones largas. |
| **Juegos (FPS medios)** | **+2 % a +6 %** *(variable según cuello de botella)* | Cuando el límite es la GPU, los FPS máximos apenas cambian; el mayor beneficio está en la estabilidad. |
| **Juegos (1 % Lows / micro-tirones)** | **+8 % a +20 % más estable** | Frametimes más limpios combinando servicios bloqueados + **Game Booster** + **ProBalance** + **App Sleep**. |
| **Arranque del sistema** | **15 % a 35 % más rápido** | Menos servicios automáticos y aplicaciones arrancando al iniciar sesión. |
| **Espacio en disco recuperable** | **2 GB a 20+ GB** | Temporales, caché de Windows Update, almacén WinSxS (DISM), archivos grandes y duplicados SHA-256. |

> **Nota**: En equipos modestos o con 8–16 GB de RAM el cambio se nota de forma directa en fluidez, arranque y memoria libre. En equipos de gama alta el beneficio principal es un sistema más predecible, sin picos de CPU/disco en segundo plano y con frametimes más estables.

---

## Capturas de la Interfaz

**Auditoría en tiempo real** (181 servicios, tareas y políticas con Modo Guardián y detección de reinicio pendiente):
![Nesasio — Auditoría en tiempo real](assets/screenshots/audit.jpg)

**Monitor de Identificadores (Handles y RAM)** por proceso:
![Nesasio — Identificadores y RAM](assets/screenshots/handles.png)

**Rendimiento** (ProBalance, reglas persistentes de prioridad/afinidad CPU, Game Booster y Modo Sueño):
![Nesasio — Rendimiento y ProBalance](assets/screenshots/performance.png)

---

## Instalación y Uso Rápido

### Descarga Directa (Recomendado)
Descarga la versión estable lista para ejecutar desde [**Releases (v1.0.0)**](https://github.com/Carloscruzvalencia/Nesasio-WindowsAnalyzer/releases/latest), descomprime el archivo `.zip` y haz doble clic en **`Nesasio.bat`**.

### Requisitos del Sistema
- **Sistema Operativo**: Windows 10 o Windows 11 (64 bits).
- **Entorno de Ejecución**: Python 3.10 o superior en el `PATH` (`tkinter` viene incluido de serie; no requiere instalar paquetes con `pip`).
- **Permisos**: Administrador (la aplicación solicita elevación UAC únicamente al aplicar cambios en el sistema).

### Lanzamiento en 1 Clic (Recomendado)
Haz doble clic en **`Nesasio.bat`**. Iniciará la aplicación en modo silencioso (`pythonw.exe -B`) sin abrir ventanas de consola.

```cmd
:: Lanzamiento directo desde CMD o PowerShell:
Nesasio.bat
```

### Ejecución Manual
```cmd
:: 1. Acceder al directorio del proyecto
cd nesasio

:: 2. Iniciar la aplicación directamente (sin dependencias externas)
python -B app\auditor_gui.py

:: Opcional: iniciar con el Modo Guardián activado desde el arranque
python -B app\auditor_gui.py --guardian
```

> **Primer arranque**: Al iniciar **Nesasio** por primera vez se muestra un aviso legal y relevo de responsabilidad obligatorio (solo aparece una vez). Si se rechaza o se cierra la ventana sin aceptar, la aplicación se cierra automáticamente antes de cargar la interfaz principal.

---

## Módulos de la Interfaz

| Pestaña / Módulo | Alcance Técnico |
| :--- | :--- |
| **Auditoría** | Vigilancia cada 1s de 181 servicios, procesos, rutas de tareas programadas y políticas de Registro; **Modo Guardián** en vivo; **Detectar activos** protegiendo 62 servicios críticos del núcleo; acciones en lote y script maestro (`app/optimize_system.ps1`). |
| **Identificadores** | Monitor agrupado de handles y RAM por proceso cada 2s (`GetProcessHandleCount`, `GetProcessMemoryInfo`), protección de procesos críticos y reinicio limpio de `explorer.exe`. |
| **Rendimiento** | Reglas persistentes de prioridad y afinidad CPU (`app/nesasio_config.json`), motor **ProBalance**, **Game Booster** con escáner de librerías de Steam y **Modo Sueño (App Sleep / Freezer)** mediante `NtSuspendProcess` / `NtResumeProcess`. |
| **Red y Sistema** | Perfiles de red (**Máximo / Eco / Mínimo**), monitor TCP por proceso (`netstat` + `QueryFullProcessImageNameW`) con bloqueo en Firewall en 1 clic (`NesasioBlock_*`), sensores **SMART** de discos y gestor de **Drivers y Backup** (Windows Update + Winget/Chocolatey + `pnputil`). |
| **Tweaks** | 27 ajustes clasificados en `SAFE` y `CAUTION` con verificación real, **Guardián Tweaks** en tiempo real y **Post-Update Auto-Reapply** (`NesasioPostUpdateReapply`). |
| **Apps y Limpieza** | Desinstalador de 66 paquetes Appx/OneDrive, programas Win32 con escáner de restos en disco y Registro, actualizador masivo **Winget**, limpieza automática cada `N` días (`NesasioAutoCleanup`), archivos grandes, duplicados SHA-256 y análisis/limpieza **WinSxS (DISM)**. |

---

## Estructura del Proyecto

```text
nesasio/
├── Nesasio.bat                      # Lanzador principal sin consola (pythonw.exe -B)
├── assets/
│   ├── banner.png                   # Banner principal de cabecera
│   ├── logo.png                     # Emblema transparente (512x512)
│   └── badges/                      # Insignias SVG locales (sin rastreadores externos)
├── app/
│   ├── assets/                      # Icono multi-resolución (.ico) y PNGs de interfaz
│   ├── auditor_gui.py               # Ventana principal, navegación y motor de auditoría
│   ├── panels.py                    # Componentes UI, Aviso Legal, Tweaks, Handles, Apps y Limpieza
│   ├── performance_panel.py         # ProBalance, CPU, Game Booster (Steam) y App Sleep
│   ├── network_hardware_panel.py    # Perfiles de red, Firewall, SMART y Drivers
│   ├── software_cleaner_panel.py    # Desinstalador Win32 + restos, Winget Updater y limpieza profunda
│   ├── catalogs.py                  # Catálogos de servicios, impactos, Tweaks y Appx
│   ├── win_api.py                   # Wrappers nativos Win32, Registro, PowerShell y escáner Steam
│   └── optimize_system.ps1          # Script maestro de optimización del sistema
├── PRIVACY.md                       # Acuerdo de Honestidad, Transparencia y Privacidad
├── LICENSE                          # Licencia MIT + Relevo de Responsabilidad
└── .gitignore
```

---

## Acuerdo de Honestidad y Privacidad

**Nesasio** opera de forma **100 % local**. No recopila datos personales, no incluye telemetría ni analítica y **no extrae ni utiliza información del usuario para entrenar modelos de IA**. Las únicas conexiones salientes ocurren cuando las solicitas explícitamente (catálogo de drivers de Windows Update, Winget/Chocolatey o test manual HTTPS 443). Consulta el documento completo en [PRIVACY.md](PRIVACY.md).

---

## Relevo de Responsabilidad

Esta herramienta realiza modificaciones administrativas avanzadas en Windows (servicios, Registro, tareas programadas, Firewall, drivers y procesos). Su uso se realiza **bajo tu exclusiva responsabilidad**. Los autores y colaboradores quedan expresamente exentos de cualquier responsabilidad legal, económica o técnica por pérdida de datos, inestabilidad o fallos del sistema. Crea siempre un punto de restauración antes de aplicar cambios. Consulta los términos completos en [LICENSE](LICENSE).

---

## Contacto

Para consultas generales, propuestas de mejora o reportes de seguridad relacionados con **Nesasio**, puedes comunicarte directamente a través de:

- **Consultas generales y soporte**: [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com)
- **Reportes de vulnerabilidades y seguridad**: [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com)

---

## Licencia y Atribución

Este proyecto es software libre y de código abierto bajo los términos de la **Licencia MIT** con relevo expreso de responsabilidad. Puedes consultar el texto íntegro en el archivo [LICENSE](LICENSE).

> **Aviso**: Cualquier redistribución o uso de este código debe preservar el aviso de copyright original y la atribución a los autores del proyecto.

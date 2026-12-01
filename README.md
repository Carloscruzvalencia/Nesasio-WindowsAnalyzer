<div align="center">

<img src="assets/banner.png" alt="Nesasio Banner" width="480" />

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

> **Nesasio** es una suite nativa, ligera y 100 % local para auditar Windows 10/11 en tiempo real, controlar servicios, rendimiento, red, discos y software sin dependencias externas, sin binarios sin firma y sin telemetría.

</div>

---

## Comparativa de Características

| Funcionalidad / Aspecto Clave | Nesasio | Scripts / Suites genéricas |
| :--- | :---: | :---: |
| **Auditoría continua cada 1s vía Win32 nativa (`181` servicios, tareas y políticas)** | Sí | No |
| **Doble Modo Guardián en vivo (Servicios/Procesos + Tweaks) y Post-Update (`SYSTEM`)** | Sí | No |
| **Bloqueo per-user (`_xxxxx`), limpieza de `TriggerInfo` y detección de `NOT_STOPPABLE`** | Sí | No |
| **ProBalance, afinidad/prioridad CPU, Game Booster (Steam) y App Sleep (`NtSuspendProcess`)** | Sí | De pago |
| **Monitor de Identificadores (Handles/RAM) y rescate de `explorer.exe`** | Sí | No |
| **Perfiles de red (`Máximo / Eco / Mínimo`) y bloqueo en Windows Firewall en 1 clic** | Sí | No |
| **Salud SMART de discos + Driver Updater (Windows Update + Winget/Choco) + Backup** | Sí | De pago |
| **Desinstalador Appx/Win32 con restos, Winget Updater y limpieza auto/SHA-256/WinSxS** | Sí | Parcial / De pago |
| **Código abierto auditable, sin anuncios, sin telemetría y sin entrenamiento de IA** | Sí | No |

---

## Impacto Estimado en el Sistema

Rangos orientativos en Windows 10/11 estándar (**dependiendo de tu hardware y programas instalados, la mejora puede ser mayor o menor**):

| Métrica | Qué puedes esperar habitualmente |
| :--- | :--- |
| **Servicios y procesos en segundo plano** | **45 a 75 menos** (catálogo de 119 servicios + *Detectar activos*, protegiendo 62 servicios críticos) |
| **RAM libre / CPU en reposo** | **+0,8 GB a +2,5 GB** de RAM libre · CPU en reposo de 3–8 % con picos a **0–1 % estable** |
| **Identificadores (Handles)** | **−25 % a −45 %** menos carga en el kernel |
| **Juegos (FPS / estabilidad)** | **+2 % a +6 %** FPS medios · **+8 % a +20 %** más estabilidad en *1 % lows* y *frametimes* |
| **Arranque y disco** | Arranque **15 % a 35 % más rápido** · **2 GB a 20+ GB** recuperables (temporales, WinSxS, duplicados) |

---

## Capturas de la Interfaz

![Nesasio — Auditoría en tiempo real](assets/screenshots/audit.jpg)

<table>
  <tr>
    <td><img src="assets/screenshots/handles.png" alt="Identificadores y RAM" /></td>
    <td><img src="assets/screenshots/performance.png" alt="Rendimiento y ProBalance" /></td>
  </tr>
</table>

---

## Instalación y Uso Rápido

- **Requisitos**: Windows 10/11 (64 bits) y **Python 3.10+** en el `PATH` (cero paquetes `pip` externos).
- **Descarga directa**: baja **`Nesasio-v1.0.0.zip`** desde [**Releases (v1.0.0)**](https://github.com/Carloscruzvalencia/Nesasio-WindowsAnalyzer/releases/latest), descomprime y haz doble clic en **`Nesasio.bat`**.

```cmd
:: Lanzamiento silencioso (sin consola)
Nesasio.bat

:: Lanzamiento manual desde terminal (opcional: --guardian)
python -B app\auditor_gui.py
```

> En el primer arranque aparece un aviso legal y relevo de responsabilidad obligatorio (solo una vez). Si no se acepta, la aplicación se cierra automáticamente.

---

## Privacidad, Responsabilidad y Licencia

- **Privacidad y Honestidad ([PRIVACY.md](PRIVACY.md))**: ejecución 100 % local, cero telemetría, cero analítica y **cero extracción o uso de datos para entrenar modelos de IA**.
- **Relevo de Responsabilidad ([LICENSE](LICENSE))**: esta herramienta modifica servicios, Registro, Firewall, drivers y procesos de Windows bajo tu exclusiva responsabilidad. Los autores quedan exentos de cualquier responsabilidad legal, económica o técnica. Crea siempre un punto de restauración antes de aplicar cambios.
- **Contacto y Seguridad**: [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com)
- **Licencia**: software libre bajo **Licencia MIT** ([LICENSE](LICENSE)).

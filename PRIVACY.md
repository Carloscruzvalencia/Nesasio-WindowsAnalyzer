# Acuerdo de Honestidad, Transparencia y Privacidad (Privacy & Honesty Pledge)

**Nesasio** se rige por un compromiso estricto de honestidad y respeto absoluto por la privacidad del usuario:

## 1. Cero recopilación de datos
- Esta aplicación **NO recopila, almacena remotamente, vende ni comparte** ningún dato personal, identificador de equipo, dirección IP, lista de procesos, configuración, log ni métrica de uso.
- No incluye telemetría propia, analítica, rastreadores, publicidad ni SDKs de terceros.

## 2. Cero entrenamiento de IA / Machine Learning
- **Ningún dato del usuario** (ni archivos, ni configuraciones, ni inventarios del sistema, ni registros de actividad) se extrae, envía ni utiliza para entrenar modelos de inteligencia artificial o aprendizaje automático.

## 3. Ejecución 100 % local y auditable
- Todo el código fuente se entrega en texto plano legible (`.py`, `.ps1`, `.bat`), sin ofuscación, sin binarios empaquetados ocultos y sin dependencias externas.
- La configuración del usuario (`app/nesasio_config.json`) y los scripts programados opcionales (`app/auto_cleanup.ps1`, `app/reapply_telemetry.ps1`) se guardan exclusivamente en tu disco local y están excluidos del repositorio mediante `.gitignore`.

## 4. Conexiones de red estrictamente explícitas
Nesasio **nunca se conecta a servidores propios ni realiza conexiones ocultas en segundo plano**. Las únicas conexiones salientes ocurren cuando tú las solicitas explícitamente:
- **Catálogo oficial de Windows Update** (al pulsar *Buscar/Instalar actualizaciones de drivers*).
- **Winget / Chocolatey** (al pulsar *Buscar/Actualizar software o drivers*).
- **Comprobación manual de conectividad HTTPS (puerto 443)** en el panel *Red y Seguridad*.

---

*If you want to verify every single line of code before running it, you are encouraged to read the source files in `app/` directly.*

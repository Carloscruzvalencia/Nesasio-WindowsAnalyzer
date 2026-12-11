import fnmatch
import os
import subprocess

from win_api import (
    SERVICE_RUNNING,
    SERVICE_START_PENDING,
    get_all_services,
    is_onedrive_installed,
    read_reg_dword,
    read_reg_value,
    read_service_start,
)

CLOUD_SYNC_SERVICES = [
    "CryptSvc", "WinHttpAutoProxySvc", "NlaSvc", "Wcmsvc",
    "Dnscache", "Dhcp", "nsi", "LanmanWorkstation",
]
OPTIONAL_NET_SERVICES = ["WinHttpAutoProxySvc", "NlaSvc", "LanmanWorkstation"]
CRITICAL_NET_SERVICES = ["CryptSvc", "Wcmsvc", "Dnscache", "Dhcp", "nsi"]

CORE_WINDOWS_SERVICES = {
    "appinfo", "appxsvc", "audioendpointbuilder", "audiosrv", "bfe", "brokerinfrastructure",
    "camsvc", "coremessagingregistrar", "cryptsvc", "dcomlaunch", "dhcp", "dispbrokerdesktopsvc",
    "dnscache", "dps", "esifsvc", "eventlog", "eventsystem", "fontcache", "gpsvc", "hidserv",
    "keyiso", "lanmanworkstation", "lsm", "mdcoresvc", "mpssvc", "ncbservice", "netprofm",
    "nsi", "nvdisplay.containerlocalsystem", "plugplay", "power", "profsvc", "rpceptmapper",
    "rpcss", "rstmwservice", "rtkaudiouniversalservice", "samss", "schedule", "securityhealthservice",
    "sens", "sppsvc", "staterepository", "steam client service", "systemeventsbroker",
    "textinputmanagementservice", "themes", "timebrokersvc", "tokenbroker", "udkusersvc",
    "usermanager", "vaultsvc", "wcmsvc", "wdnissvc", "webthreatdefsvc", "webthreatdefusersvc",
    "windefend", "winhttpautoproxysvc", "winmgmt", "wlansvc", "wscsvc", "w32time", "wuauserv",
}

IMPACT_MAP = {
    "cryptsvc": "CRITICO: rompe validacion SSL/TLS y sincronizacion HTTPS (Steam Cloud, launchers, Store)",
    "winhttpautoproxysvc": "Puede romper deteccion de proxy y sincronizacion HTTP/HTTPS en clientes",
    "nlasvc": "Las apps pueden creer que no hay internet y fallar al sincronizar en la nube",
    "wcmsvc": "Afecta a la gestion automatica de conexiones Wi-Fi y Ethernet",
    "dnscache": "CRITICO: rompe resolucion de nombres DNS y conexion a servidores",
    "dhcp": "CRITICO: impide obtener IP automatica del router",
    "nsi": "CRITICO: rompe el estado de red del sistema",
    "lanmanworkstation": "Impide acceder a carpetas compartidas SMB e impresoras en red",
    "ssdpsrv": "Puede impedir detectar impresoras de red, NAS o dispositivos DLNA/Chromecast",
    "upnphost": "Impide descubrir o compartir dispositivos UPnP en red local",
    "fdrespub": "Este PC deja de verse en la red local (carpetas/impresoras compartidas)",
    "fdphost": "Puede impedir detectar impresoras y dispositivos en red local",
    "lmhosts": "Sin resolucion NetBIOS para equipos antiguos en red local",
    "termservice": "Impide conexiones entrantes de Escritorio Remoto (RDP)",
    "sessionenv": "Impide sesiones remotas RDP",
    "umrdpservice": "Sin redireccion de impresoras/puertos dentro de Escritorio Remoto",
    "remoteregistry": "Impide editar el Registro desde otro equipo en red",
    "winrm": "Impide administracion remota por PowerShell/WinRM",
    "netlogon": "Afecta a inicio de sesion en dominios corporativos Active Directory",
    "certpropsvc": "Sin propagacion de certificados de tarjetas inteligentes en dominio",
    "dssvc": "Puede afectar a compartido de datos en apps corporativas/MDM",
    "dmenrollmentsvc": "Sin inscripcion en administracion de dispositivos (MDM/Intune)",
    "entappsvc": "Sin gestion de apps empresariales sideloaded",
    "adpsvc": "Sin proteccion avanzada de datos empresariales",
    "xblauthmanager": "Impide iniciar sesion en Xbox, Game Pass y juegos con cuenta Microsoft",
    "xblgamesave": "Impide sincronizar partidas guardadas en la nube de Xbox/Game Pass",
    "xboxgipsvc": "Pueden fallar mandos Xbox inalambricos/accesorios especiales",
    "xboxnetapisvc": "Impide multijugador y servicios de red de Xbox Live",
    "wlidsvc": "Impide iniciar sesion con cuenta Microsoft en Store, Xbox y apps UWP",
    "dosvc": "Ralentiza o bloquea descargas de Windows Update y Microsoft Store",
    "pushtoinstall": "Impide instalar apps de Microsoft Store remotamente",
    "storeexperiencehost": "Impide segundo plano y descargas automaticas de Microsoft Store",
    "wbiosrvc": "Deja de funcionar Windows Hello (lector de huellas y reconocimiento facial)",
    "scardsvr": "Dejan de funcionar lectores de tarjetas inteligentes y DNIe",
    "scdeviceenum": "No detecta lectores de tarjetas inteligentes / DNIe",
    "scpolicysvc": "Sin politicas de bloqueo al extraer tarjeta inteligente",
    "sensordataservice": "Sin rotacion automatica de pantalla ni sensores de movimiento",
    "sensorservice": "Sin brillo adaptativo ni rotacion automatica por sensor",
    "sensrsvc": "Sin monitoreo de sensores ambientales/luz",
    "semgrsvc": "Sin pagos NFC ni elemento seguro",
    "walletservice": "Sin cartera digital / pagos NFC de Windows",
    "penservice": "Puede afectar a botones y funciones de lapiz tactil (Windows Ink)",
    "spooler": "ATENCION: dejan de funcionar TODAS las impresoras (fisicas e Imprimir a PDF)",
    "printnotify": "Sin notificaciones ni ventanas de estado de impresoras",
    "printworkflowusersvc": "Impide imprimir desde apps modernas UWP / Store",
    "fax": "Sin envio ni recepcion de fax",
    "googleupdater*": "Desactiva servicios en segundo plano de actualizacion automatica de Google",
    "jhi_service": "Sin servicio Intel Dynamic Application Loader (Intel ME/DAL)",
    "cplspcon": "Sin proteccion de contenido HDCP en grafica integrada Intel (solo DRM 4K)",
    "cphs": "Sin servicio Intel Content Protection HECI (solo DRM/HDCP en iGPU Intel)",
    "intel(r) capability licensing service tcp ip interface": "Sin servicio de licencias TCP/IP de Intel Management Engine",
    "googlechromeelevationservice": "En manual: solo arranca cuando Chrome actualiza manualmente",
    "intel(r) tpm provisioning service": "Sin aprovisionamiento en segundo plano de Intel TPM",
    "iphlpsvc": "Sin tuneles IPv6/Teredo heredados (IPv4 normal sigue funcionando)",
    "lanmanserver": "Impide compartir carpetas o impresoras de ESTE PC hacia otros equipos en red",
    "shellhwdetection": "Desactiva ventanas automaticas de Reproduccion automatica (AutoPlay USB)",
    "gameinputredistservice": "En manual: solo arranca si un juego usa Microsoft GameInput",
    "bthavctpsvc": "En manual: solo arranca al conectar auriculares/altavoces Bluetooth",
    "wpnusersvc": "Desactiva notificaciones push en el centro de notificaciones de Windows",
    "wpnuserservice": "Desactiva notificaciones push en el centro de notificaciones de Windows",
    "wpnservice": "Desactiva el servicio del sistema de notificaciones push de Windows",
    "cbdhsvc": "Desactiva historial del portapapeles (Win+V); Ctrl+C/Ctrl+V sigue funcionando",
    "npsmsvc": "Quita el minicontrol multimedia en el control de volumen y pantalla de bloqueo",
    "policyagent": "Solo necesario para VPN empresariales con directivas IPsec",
    "installservice": "En manual: solo arranca al instalar/actualizar apps de Microsoft Store",
    "clipsvc": "En manual: solo arranca al abrir/instalar apps con licencia de Microsoft Store",
    "storsvc": "En manual: solo arranca al abrir Configuracion de almacenamiento / Storage Sense",
    "rmsvc": "En manual: gestion de modo avion/radio (sin efecto en PC de sobremesa)",
    "usosvc": "En manual: evita que Windows Update busque actualizaciones en segundo plano solo",
    "hvhost": "Solo necesario si usas Hyper-V, WSL2 o Windows Sandbox",
    "displayenhancementservice": "Solo gestiona brillo adaptativo por sensor de luz",
    "svchostsplitthresholdinkb": "Agrupa servicios en menos procesos svchost.exe (ahorra 2000-4000 identificadores)",
    "isdynamicsearchboxenabled": "Desactiva Search Highlights (dibujos/noticias en la barra de busqueda)",
    "enabledynamiccontentinwsb": "Impide contenido dinamico web en SearchHost",
    "allowcloudsearch": "Desactiva busqueda en la nube desde el menu Inicio",
    "disablewebsearch": "Desactiva busquedas web en Inicio (reduce procesos msedgewebview2)",
    "connectedsearchuseweb": "Impide que la busqueda de Windows use internet",
    "showsyncprovidernotifications": "Elimina anuncios/sugerencias de OneDrive en el Explorador de archivos",
    "wwansvc": "Sin datos moviles 4G/5G en portatiles con modem integrado",
    "mcmsvc": "Sin mensajeria de operador en modem 4G/5G",
    "smsrouter": "Sin recepcion/envio de SMS en PC con modem",
    "phonesvc": "Sin funciones de telefonia / Enlace movil",
    "tapisrv": "Sin soporte de telefonia TAPI heredada",
    "mapsbroker": "Sin mapas offline de Windows",
    "lfsvc": "Las apps no podran obtener tu ubicacion GPS/Wi-Fi",
    "autotimesvc": "Sin ajuste automatico de zona horaria segun ubicacion",
    "icssvc": "Impide compartir internet como Zona con cobertura inalambrica (Hotspot)",
    "fhsvc": "Deja de funcionar Historial de archivos (copias automaticas)",
    "sdrsvc": "Deja de funcionar Copias de seguridad y restauracion de Windows",
    "sysmain": "Apps frecuentes pueden tardar un poco mas en abrir (sin precarga en RAM)",
    "dusmsvc": "Sin medicion del consumo de datos de red en Configuracion",
    "trkwks": "Sin reparacion automatica de accesos directos rotos en NTFS",
    "wmpnetworksvc": "Sin compartir biblioteca multimedia por red (WMP/DLNA)",
    "workfolderssvc": "Sin sincronizacion de Carpetas de trabajo corporativas",
    "refsdedupsvc": "Sin deduplicacion en volumenes ReFS (solo servidores/Workstations)",
    "iastorafsservice": "Sin telemetria/funciones extra de almacenamiento Intel RST",
    "lms": "Sin servicio de administracion local Intel AMT/ME",
    "embeddedmode": "Solo usado en dispositivos embebidos/kiosco",
    "dcsvc": "Sin configuracion declarativa MDM",
    "cdpsvc": "Sin sincronizacion entre dispositivos ni Compartir en proximidad",
    "cdpusersvc": "Sin sincronizacion de actividades/portapapeles entre dispositivos",
    "onesyncsvc": "Falla sincronizacion de Correo, Calendario y Contactos de Windows",
    "cloudbackuprestoresvc": "Sin copia de seguridad de configuracion en cuenta Microsoft",
    "pimindexmaintenancesvc": "Falla busqueda de contactos en Correo/Calendario de Windows",
    "unistoresvc": "Falla almacenamiento de Correo, Calendario y Contactos",
    "userdatasvc": "Falla acceso de apps UWP a contactos y calendario",
    "messagingservice": "Sin mensajeria SMS sincronizada",
    "bcastdvruserservice": "Sin grabacion de pantalla/clips con Xbox Game Bar (Win+G)",
    "dolbydaxapi": "Sin panel ni ecualizador de audio Dolby Atmos/Audio",
    "fmservice*": "Sin mejoras de microfono/audio Fortemedia",
    "fmaposervice": "Sin procesamiento de audio Fortemedia APO",
    "fvsvc": "Sin servicios auxiliares de voz/audio Fortemedia",
    "*igcc*": "Sin centro de control de graficos Intel (IGCC)",
    "igfxcuiservice2.0.0.0": "Sin menu contextual/perfiles de graficos Intel antiguos",
    "libreofficemaintenance": "Sin comprobacion automatica de actualizaciones de LibreOffice",
    "wpcmonsvc": "Desactiva Control parental / Microsoft Family Safety",
    "wcncsvc": "Sin configuracion rapida de Wi-Fi por boton WPS",
    "wsaifabricsvc": "Desactiva servicios locales de IA / Copilot+",
    "widgetboard": "Sin panel de Widgets en barra de tareas",
    "widgets": "Sin panel de Widgets en barra de tareas",
    "widgetservice": "Sin actualizacion de Widgets",
    "winrar": "Solo quita menu contextual e inicio automatico de WinRAR",
    "wsearch": "La busqueda en Explorador/Inicio puede ser mas lenta (sin indexado en segundo plano)",
    "searchindexer": "Detiene el indexador de Windows Search (WSearch)",
    "softlandingtask": "Desactiva consejos/notificaciones promocionales de Windows (SoftLanding)",
    "allownewsandinterests": "Bloquea Widgets / Noticias e intereses por politica de Registro",
    "displayparameters": "Muestra informacion tecnica detallada en pantallas azules (BSOD)",
    "enabled": "Desactiva Aislamiento del nucleo (HVCI) para mas rendimiento (reduce proteccion de kernel)",
    "hiberbootenabled": "Desactiva Inicio rapido para mayor estabilidad y evitar bloqueos de drivers",
    "appcaptureenabled": "Desactiva captura/grabacion de Xbox Game Bar",
    "gamedvr_enabled": "Desactiva Game DVR en segundo plano",
    "allowgamedvr": "Bloquea Xbox Game Bar / Game DVR por politica",
    "disablelocation": "Desactiva seguimiento de ubicacion global de Windows",
    "rotatinglockscreenoverlayenabled": "Quita consejos y anuncios en la pantalla de bloqueo",
    "subscribedcontent-338387enabled": "Quita sugerencias en la pantalla de bloqueo",
    "disableaidataanalysis": "Desactiva analisis de Windows Recall para mayor privacidad",
    "allowrecallenablement": "Impide activar Windows Recall",
    "searchboxtaskbarmode": "Oculta el cuadro de busqueda de la barra de tareas",
    "bingsearchenabled": "Desactiva resultados web de Bing en la busqueda de Windows",
    "disablesearchboxsuggestions": "Desactiva sugerencias web de Bing en el menu Inicio",
    "appsuselighttheme": "Activa el modo oscuro para aplicaciones",
    "systemuseslighttheme": "Activa el modo oscuro para el sistema Windows",
    "taskbarendtask": "Habilita 'Finalizar tarea' con clic derecho en barra de tareas",
    "showtaskviewbutton": "Oculta el boton Vista de tareas en la barra de tareas",
    "hwschmode": "Activa HAGS (Programacion de GPU acelerada por hardware; requiere reinicio)",
    "systemresponsiveness": "Optimiza prioridad de red/multimedia para menor latencia",
    "win32priorityseparation": "Prioriza rendimiento y respuesta de la app en primer plano (0x26 / 38)",
    "\\microsoft\\windows\\windowsstore\\": "Desactiva mantenimiento y actualizaciones automaticas de Microsoft Store",
    "\\microsoft\\windows\\installservice\\": "Desactiva tareas de instalacion/reparacion automatica de Store",
    "autodownload": "Impide descargas/actualizaciones automaticas de apps de Microsoft Store",
    "globaluserdisabled": "Bloquea ejecucion en segundo plano de apps UWP/Store",
    "backgroundappglobaltoggle": "Bloquea ejecucion en segundo plano global de apps UWP",
    "turnoffwindowscopilot": "Desactiva Windows Copilot",
    "disablewindowsconsumerfeatures": "Evita instalacion automatica de apps sugeridas/bloatware",
    "crossdeviceresume": "Desactiva 'Reanudar desde el teléfono' (Cross-Device Resume de Windows 11)",
    "diagtrack": "Detiene el envío de telemetría de uso y diagnóstico a Microsoft",
    "dmwappushservice": "Detiene el enrutamiento de mensajes push WAP usado por telemetría",
    "wersvc": "Desactiva el envío automático de informes de fallos a Microsoft",
    "wercplsupport": "Desactiva el historial de informes de fallos en el Panel de control",
    "dps": "Desactiva el diagnóstico automático de problemas de Windows",
    "wdiservicehost": "Desactiva el host de servicios de diagnóstico de rendimiento",
    "wdisystemhost": "Desactiva el host del sistema de diagnóstico de rendimiento",
    "diagsvc": "Desactiva la ejecución automática de paquetes de diagnóstico",
    "troubleshootingsvc": "Desactiva el solucionador automático recomendado de Windows",
    "pcasvc": "Desactiva el Asistente de compatibilidad para programas antiguos",
    "wisvc": "Desactiva el programa Windows Insider (compilaciones beta)",
    "wuqisvc": "Desactiva métricas de calidad y recomendaciones de Windows 11",
    "whesvc": "Desactiva trazas locales de salud y rendimiento (Windows Health)",
    "inventorysvc": "Desactiva el inventario en segundo plano de compatibilidad de apps",
    "retaildemo": "Desactiva el modo demostración de tiendas/escaparate",
    "edgeupdate": "Desactiva la actualización automática en segundo plano de Edge",
    "edgeupdatem": "Desactiva el servicio auxiliar de actualización de Microsoft Edge",
    "axinstsv": "Desactiva el instalador heredado de controles ActiveX",
    "shpamsvc": "Desactiva gestión de cuentas en modo PC compartido (aulas/oficinas)",
    "snmptrap": "Desactiva recepción de alertas SNMP de equipos de red corporativos",
}

CATEGORY_SETS = [
    ("Telemetría y Diagnóstico", {
        "diagtrack", "dmwappushservice", "wersvc", "wercplsupport", "dps", "wdiservicehost",
        "wdisystemhost", "diagsvc", "troubleshootingsvc", "pcasvc", "wisvc", "wuqisvc",
        "whesvc", "inventorysvc",
    }),
    ("Red y Acceso Remoto", {
        "ssdpsrv", "upnphost", "fdrespub", "fdphost", "lmhosts", "remoteregistry", "winrm",
        "termservice", "sessionenv", "umrdpservice", "icssvc", "wcncsvc", "dusmsvc",
        "snmptrap", "iphlpsvc", "lanmanserver", "policyagent", "rmsvc",
    }),
    ("Xbox, Gaming y Store", {
        "xblauthmanager", "xblgamesave", "xboxgipsvc", "xboxnetapisvc", "wlidsvc",
        "pushtoinstall", "dosvc", "installservice", "clipsvc", "bcastdvruserservice",
        "gameinputredistservice",
    }),
    ("Hardware, Audio y Sensores", {
        "wbiosrvc", "scardsvr", "scdeviceenum", "scpolicysvc", "sensordataservice",
        "sensorservice", "sensrsvc", "penservice", "spooler", "printnotify",
        "printworkflowusersvc", "fax", "displayenhancementservice", "walletservice",
        "semgrsvc", "bthavctpsvc", "shellhwdetection",
    }),
    ("Telefonía, GPS y Módem", {
        "phonesvc", "tapisrv", "smsrouter", "wwansvc", "mcmsvc", "mapsbroker",
        "lfsvc", "autotimesvc",
    }),
    ("Nube y Cuenta de Usuario", {
        "cdpsvc", "cdpusersvc", "onesyncsvc", "cloudbackuprestoresvc", "pimindexmaintenancesvc",
        "unistoresvc", "userdatasvc", "messagingservice", "wpnservice", "wpnuserservice",
        "cbdhsvc", "npsmsvc",
    }),
    ("Actualizadores y Terceros", {
        "*igcc*", "igfxcuiservice2.0.0.0", "dolbydaxapi", "fmservice*", "fmaposervice",
        "fvsvc", "libreofficemaintenance", "googleupdater*", "jhi_service", "cplspcon",
        "cphs", "intel(r) capability licensing service tcp ip interface",
        "googlechromeelevationservice", "intel(r) tpm provisioning service",
        "edgeupdate", "edgeupdatem",
    }),
    ("Empresa y Dominio", {
        "netlogon", "adpsvc", "entappsvc", "dmenrollmentsvc", "dcsvc", "certpropsvc",
        "dssvc", "workfolderssvc", "embeddedmode", "retaildemo", "axinstsv", "shpamsvc",
        "hvhost", "refsdedupsvc",
    }),
    ("Sistema y Almacenamiento", {
        "fhsvc", "sdrsvc", "sysmain", "trkwks", "wmpnetworksvc", "wpcmonsvc",
        "wsaifabricsvc", "iastorafsservice", "lms", "wsearch", "storsvc", "usosvc",
    }),
]

TELEMETRY_LOW = CATEGORY_SETS[0][1] | {"axinstsv", "shpamsvc"}

# (Nombre visible, [patrones Appx], es_bloatware_seguro, impacto, es_onedrive)
APPX_CATALOG = [
    ("3D Builder", ["Microsoft.3DBuilder"], True, "Sin impacto (editor 3D antiguo)", False),
    ("3D Viewer", ["Microsoft.Microsoft3DViewer"], True, "Sin impacto (visor de modelos 3D)", False),
    ("Alarms & Clock", ["Microsoft.WindowsAlarms"], False, "Quita la app Reloj, alarmas y temporizador", False),
    ("Amazon", ["Amazon.com.Amazon*"], True, "Sin impacto (app promocional de Amazon)", False),
    ("Bing Finance", ["Microsoft.BingFinance"], True, "Sin impacto (noticias financieras de Bing)", False),
    ("Bing Food & Drink", ["Microsoft.BingFoodAndDrink"], True, "Sin impacto (recetas de Bing)", False),
    ("Bing Health & Fitness", ["Microsoft.BingHealthAndFitness"], True, "Sin impacto (salud/fitness de Bing)", False),
    ("Bing News / Microsoft News", ["Microsoft.BingNews"], True, "Sin impacto (noticias de Microsoft/Bing)", False),
    ("Bing Sports", ["Microsoft.BingSports"], True, "Sin impacto (deportes de Bing)", False),
    ("Bing Translator", ["Microsoft.BingTranslator"], True, "Sin impacto (traductor de Bing)", False),
    ("Bing Travel", ["Microsoft.BingTravel"], True, "Sin impacto (viajes de Bing)", False),
    ("Bing Weather", ["Microsoft.BingWeather"], True, "Sin impacto (app El Tiempo de Windows)", False),
    ("Bubble Witch 3 Saga", ["*BubbleWitch3Saga*"], True, "Sin impacto (juego preinstalado)", False),
    ("Calculator", ["Microsoft.WindowsCalculator"], False, "ATENCION: elimina la Calculadora de Windows", False),
    ("Camera", ["Microsoft.WindowsCamera"], False, "ATENCION: elimina la app Camara de Windows", False),
    ("Candy Crush Saga", ["*CandyCrushSaga*"], True, "Sin impacto (juego preinstalado)", False),
    ("Candy Crush Soda Saga", ["*CandyCrushSodaSaga*"], True, "Sin impacto (juego preinstalado)", False),
    ("Clipchamp Video Editor", ["Clipchamp.Clipchamp"], True, "Quita el editor de video Clipchamp", False),
    ("Cortana", ["Microsoft.549981C3F5F10"], True, "Sin impacto (asistente Cortana obsoleto)", False),
    ("Dev Home", ["Microsoft.Windows.DevHome"], True, "Quita panel Dev Home para desarrolladores", False),
    ("Disney+", ["Disney.37853FC22B2CE", "*Disney*"], True, "Quita la app de streaming Disney+", False),
    ("Duolingo", ["*Duolingo*"], True, "Sin impacto (app promocional de Duolingo)", False),
    ("Facebook", ["*Facebook*"], True, "Quita la app de Facebook", False),
    ("FarmVille 2", ["*FarmVille2*"], True, "Sin impacto (juego preinstalado)", False),
    ("Feedback Hub", ["Microsoft.WindowsFeedbackHub"], True, "Quita Centro de opiniones de Windows", False),
    ("Get Started (Tips)", ["Microsoft.Getstarted"], True, "Sin impacto (consejos/sugerencias de Windows)", False),
    ("Instagram", ["*Instagram*"], True, "Quita la app de Instagram", False),
    ("Mail & Calendar", ["microsoft.windowscommunicationsapps"], True, "Quita Correo y Calendario clasicos", False),
    ("Maps", ["Microsoft.WindowsMaps"], True, "Quita la app Mapas de Windows", False),
    ("Microsoft Copilot", ["Microsoft.Copilot", "Microsoft.Windows.Ai.Copilot.Provider"], True, "Quita Microsoft Copilot", False),
    ("Microsoft Family", ["MicrosoftCorporationII.MicrosoftFamily"], True, "Quita Control parental / Family Safety", False),
    ("Microsoft Journal", ["Microsoft.MicrosoftJournal"], True, "Quita app de notas con lapiz Journal", False),
    ("Microsoft Messaging", ["Microsoft.Messaging"], True, "Sin impacto (mensajeria SMS obsoleta)", False),
    ("Microsoft Sticky Notes", ["Microsoft.MicrosoftStickyNotes"], False, "Quita Notas rapidas (Sticky Notes)", False),
    ("Microsoft Teams", ["MicrosoftTeams", "MSTeams"], True, "Quita Microsoft Teams personal/chat", False),
    ("Microsoft To Do", ["Microsoft.Todos"], True, "Quita app de tareas Microsoft To Do", False),
    ("Mixed Reality Portal", ["Microsoft.MixedReality.Portal"], True, "Sin impacto salvo gafas Mixed Reality", False),
    ("Movies & TV", ["Microsoft.ZuneVideo"], True, "Quita reproductor Peliculas y TV", False),
    ("Netflix", ["4DF9E0F8.Netflix", "*Netflix*"], False, "Quita la app de Netflix", False),
    ("Notepad", ["Microsoft.WindowsNotepad"], False, "ATENCION: elimina el Bloc de notas moderno", False),
    ("Office Hub", ["Microsoft.MicrosoftOfficeHub"], True, "Sin impacto (lanzador web de Microsoft 365)", False),
    ("Office Sway", ["Microsoft.Office.Sway"], True, "Sin impacto (app web Microsoft Sway)", False),
    ("OneConnect", ["Microsoft.OneConnect"], True, "Sin impacto (planes moviles de pago)", False),
    ("OneDrive", ["Microsoft.OneDriveSync"], False, "Desinstala OneDrive y bloquea sincronizacion", True),
    ("OneNote", ["Microsoft.Office.OneNote"], False, "Quita OneNote para Windows (UWP)", False),
    ("Paint", ["Microsoft.Paint"], False, "ATENCION: elimina Microsoft Paint", False),
    ("Pandora", ["*PandoraMediaInc*"], True, "Sin impacto (app promocional de Pandora)", False),
    ("Phone Link", ["Microsoft.YourPhone"], True, "Quita Enlace movil (sincronizar telefono)", False),
    ("Photos", ["Microsoft.Windows.Photos"], False, "ATENCION: elimina el visor Fotos de Windows", False),
    ("Plex", ["*Plex*"], False, "Quita la app Plex", False),
    ("Power Automate", ["Microsoft.PowerAutomateDesktop"], True, "Quita Microsoft Power Automate Desktop", False),
    ("Power BI", ["Microsoft.MicrosoftPowerBIForWindows"], True, "Quita Microsoft Power BI", False),
    ("Prime Video", ["AmazonVideo.PrimeVideo"], False, "Quita la app Amazon Prime Video", False),
    ("Print 3D", ["Microsoft.Print3D"], True, "Sin impacto (impresion 3D)", False),
    ("Skype", ["Microsoft.SkypeApp"], True, "Quita la app de Skype", False),
    ("Solitaire Collection", ["Microsoft.MicrosoftSolitaireCollection"], True, "Sin impacto (juegos de Solitario)", False),
    ("Sound Recorder", ["Microsoft.WindowsSoundRecorder"], False, "Quita la Grabadora de sonidos", False),
    ("Spotify", ["SpotifyAB.SpotifyMusic"], False, "Quita la app Spotify de Microsoft Store", False),
    ("TikTok", ["*TikTok*"], True, "Quita la app promocional de TikTok", False),
    ("TuneIn Radio", ["*TuneIn*"], True, "Sin impacto (app promocional TuneIn Radio)", False),
    ("Twitter / X", ["*Twitter*", "9E2F88E3.Twitter"], True, "Quita la app de Twitter / X", False),
    ("Xbox Console Companion", ["Microsoft.XboxApp"], True, "Quita Xbox Console Companion", False),
    ("Xbox Game Bar", ["Microsoft.XboxGamingOverlay"], True, "Quita overlay Xbox Game Bar (Win+G)", False),
    ("Xbox Identity Provider", ["Microsoft.XboxIdentityProvider"], False, "Puede impedir sesion en juegos Xbox/Store", False),
    ("Xbox Speech to Text", ["Microsoft.XboxSpeechToTextOverlay"], True, "Quita transcripcion de voz en juegos Xbox", False),
    ("YouTube", ["*YouTube*"], True, "Quita app web/Store de YouTube", False),
]

# (id, nombre, nivel, impacto, cmd_aplicar, cmd_revertir)
TWEAKS_CATALOG = [
    ("ultimate_perf", "Ultimate Performance Power Plan", "Caution",
     "Activa el plan de energia Maximo Rendimiento (mayor consumo en portatiles)",
     ("$p = powercfg.exe /list | Select-String -Pattern '([0-9a-f\\-]{36}).*(Ultimate Performance|Maximo rendimiento|Rendimiento maximo)'; "
     "if (-not $p) { powercfg.exe -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61 | Out-Null; "
     "$p = powercfg.exe /list | Select-String -Pattern '([0-9a-f\\-]{36}).*(Ultimate Performance|Maximo rendimiento|Rendimiento maximo)' }; "
     "if ($p) { powercfg.exe /setactive $p.Matches[0].Groups[1].Value }"),
     "powercfg.exe /setactive 381b4222-f694-41f0-9685-ff5bb260df2e"),
    ("hibernation", "Disable Hibernation", "Caution",
     "Libera espacio en disco (hiberfil.sys) pero desactiva la hibernacion",
     "powercfg.exe /h off", "powercfg.exe /h on"),
    ("fast_startup", "Disable Fast Startup", "Safe",
     "Mejora estabilidad de drivers y apagado real del kernel",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power' /v HiberbootEnabled /t REG_DWORD /d 0 /f",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power' /v HiberbootEnabled /t REG_DWORD /d 1 /f"),
    ("detailed_bsod", "Detailed BSOD", "Safe",
     "Muestra parametros tecnicos detallados en pantallas azules",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl' /v DisplayParameters /t REG_DWORD /d 1 /f",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl' /v DisplayParameters /t REG_DWORD /d 0 /f"),
    ("core_isolation", "Disable Core Isolation (HVCI)", "Caution",
     "Mejora rendimiento en juegos pero reduce integridad de memoria (requiere reinicio)",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity' /v Enabled /t REG_DWORD /d 0 /f",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity' /v Enabled /t REG_DWORD /d 1 /f"),
    ("gamebar", "Disable Gamebar / GameDVR", "Caution",
     "Desactiva Xbox Game Bar y grabacion de clips en segundo plano (Win+G)",
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR' /v AppCaptureEnabled /t REG_DWORD /d 0 /f; "
     "reg.exe add 'HKCU\\System\\GameConfigStore' /v GameDVR_Enabled /t REG_DWORD /d 0 /f; "
     "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\GameDVR' /v AllowGameDVR /t REG_DWORD /d 0 /f"),
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR' /v AppCaptureEnabled /t REG_DWORD /d 1 /f; "
     "reg.exe add 'HKCU\\System\\GameConfigStore' /v GameDVR_Enabled /t REG_DWORD /d 1 /f; "
     "reg.exe delete 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\GameDVR' /v AllowGameDVR /f")),
    ("location", "Disable Location Tracking", "Safe",
     "Desactiva geolocalizacion global de Windows",
     ("reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors' /v DisableLocation /t REG_DWORD /d 1 /f; "
     "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' /v Value /t REG_SZ /d Deny /f"),
     ("reg.exe delete 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors' /v DisableLocation /f; "
     "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' /v Value /t REG_SZ /d Allow /f")),
    ("lockscreen_tips", "Disable Lockscreen Tips", "Safe",
     "Elimina consejos y anuncios de la pantalla de bloqueo",
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' /v RotatingLockScreenOverlayEnabled /t REG_DWORD /d 0 /f; "
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' /v SubscribedContent-338387Enabled /t REG_DWORD /d 0 /f"),
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' /v RotatingLockScreenOverlayEnabled /t REG_DWORD /d 1 /f; "
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' /v SubscribedContent-338387Enabled /t REG_DWORD /d 1 /f")),
    ("mouse_accel", "Disable Mouse Acceleration", "Safe",
     "Desactiva aceleracion del raton (mejor precision en juegos; reiniciar sesion)",
     ("reg.exe add 'HKCU\\Control Panel\\Mouse' /v MouseSpeed /t REG_SZ /d 0 /f; "
     "reg.exe add 'HKCU\\Control Panel\\Mouse' /v MouseThreshold1 /t REG_SZ /d 0 /f; "
     "reg.exe add 'HKCU\\Control Panel\\Mouse' /v MouseThreshold2 /t REG_SZ /d 0 /f"),
     ("reg.exe add 'HKCU\\Control Panel\\Mouse' /v MouseSpeed /t REG_SZ /d 1 /f; "
     "reg.exe add 'HKCU\\Control Panel\\Mouse' /v MouseThreshold1 /t REG_SZ /d 6 /f; "
     "reg.exe add 'HKCU\\Control Panel\\Mouse' /v MouseThreshold2 /t REG_SZ /d 10 /f")),
    ("recall", "Disable Windows Recall", "Safe",
     "Desactiva capturas/analisis de IA Windows Recall y su caracteristica opcional",
     ("reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' /v DisableAIDataAnalysis /t REG_DWORD /d 1 /f; "
     "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' /v AllowRecallEnablement /t REG_DWORD /d 0 /f; "
     "dism.exe /Online /Disable-Feature /FeatureName:Recall /NoRestart"),
     ("reg.exe delete 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' /v DisableAIDataAnalysis /f; "
     "reg.exe delete 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' /v AllowRecallEnablement /f")),
    ("taskbar_search", "Disable Taskbar Search", "Safe",
     "Oculta la barra de busqueda en la barra de tareas",
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Search' /v SearchboxTaskbarMode /t REG_DWORD /d 0 /f",
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Search' /v SearchboxTaskbarMode /t REG_DWORD /d 1 /f"),
    ("wifi_sense", "Disable Wi-Fi Sense", "Safe",
     "Impide compartir redes Wi-Fi con contactos y conexion automatica a hotspots",
     ("reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\default\\WiFi\\AllowWiFiHotSpotReporting' /v Value /t REG_DWORD /d 0 /f; "
     "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\default\\WiFi\\AllowAutoConnectToWiFiSenseHotspots' /v Value /t REG_DWORD /d 0 /f"),
     ("reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\default\\WiFi\\AllowWiFiHotSpotReporting' /v Value /t REG_DWORD /d 1 /f; "
     "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\default\\WiFi\\AllowAutoConnectToWiFiSenseHotspots' /v Value /t REG_DWORD /d 1 /f")),
    ("remove_edge", "Remove Microsoft Edge", "Caution",
     "Desinstala Microsoft Edge, elimina servicios edgeupdate y bloquea reinstalacion",
     ("taskkill.exe /F /IM msedge.exe 2>$null | Out-Null; "
     "$inst = Get-ChildItem -Path \"${env:ProgramFiles(x86)}\\Microsoft\\Edge\\Application\" -Filter setup.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1; "
     "if ($inst) { Start-Process $inst.FullName -ArgumentList '--uninstall --system-level --verbose-logging --force-uninstall' -Wait }; "
     "foreach ($s in @('edgeupdate','edgeupdatem')) { Stop-Service -Name $s -Force -ErrorAction SilentlyContinue; sc.exe delete $s | Out-Null }; "
     "Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'MicrosoftEdgeUpdate*' } | Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null; "
     "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\EdgeUpdate' /v DoNotUpdateToEdgeWithChromium /t REG_DWORD /d 1 /f"),
     "reg.exe delete 'HKLM\\SOFTWARE\\Microsoft\\EdgeUpdate' /v DoNotUpdateToEdgeWithChromium /f"),
    ("dark_mode", "Enable Dark Mode", "Safe",
     "Activa el tema oscuro en Windows y aplicaciones",
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' /v AppsUseLightTheme /t REG_DWORD /d 0 /f; "
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' /v SystemUsesLightTheme /t REG_DWORD /d 0 /f"),
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' /v AppsUseLightTheme /t REG_DWORD /d 1 /f; "
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' /v SystemUsesLightTheme /t REG_DWORD /d 1 /f")),
    ("end_task_right_click", "Enable End Task With Right Click", "Safe",
     "Añade 'Finalizar tarea' al menu contextual de la barra de tareas",
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\\TaskbarDeveloperSettings' /v TaskbarEndTask /t REG_DWORD /d 1 /f",
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\\TaskbarDeveloperSettings' /v TaskbarEndTask /t REG_DWORD /d 0 /f"),
    ("hags", "Enable HAGS (GPU Scheduling)", "Safe",
     "Activa Programacion de GPU acelerada por hardware (requiere reinicio)",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers' /v HwSchMode /t REG_DWORD /d 2 /f",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers' /v HwSchMode /t REG_DWORD /d 1 /f"),
    ("windowed_opt", "Enable Optimization For Windowed Games", "Safe",
     "Reduce latencia en juegos en modo ventana/sin bordes (SwapEffectUpgrade)",
     "reg.exe add 'HKCU\\Software\\Microsoft\\DirectX\\UserGpuPreferences' /v DirectXUserGlobalSettings /t REG_SZ /d 'SwapEffectUpgradeEnable=1;' /f",
     "reg.exe add 'HKCU\\Software\\Microsoft\\DirectX\\UserGpuPreferences' /v DirectXUserGlobalSettings /t REG_SZ /d 'SwapEffectUpgradeEnable=0;' /f"),
    ("hide_taskview_widgets", "Hide Taskview and Widgets", "Safe",
     "Oculta los botones Vista de tareas y Widgets de la barra de tareas",
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' /v ShowTaskViewButton /t REG_DWORD /d 0 /f; "
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' /v TaskbarDa /t REG_DWORD /d 0 /f"),
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' /v ShowTaskViewButton /t REG_DWORD /d 1 /f; "
     "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' /v TaskbarDa /t REG_DWORD /d 1 /f")),
    ("menu_delay_zero", "Menu Show Delay Zero", "Safe",
     "Elimina el retardo de 400ms al abrir menus (requiere reiniciar Explorer/sesion)",
     "reg.exe add 'HKCU\\Control Panel\\Desktop' /v MenuShowDelay /t REG_SZ /d 0 /f",
     "reg.exe add 'HKCU\\Control Panel\\Desktop' /v MenuShowDelay /t REG_SZ /d 400 /f"),
    ("optimize_network", "Optimize Network Settings", "Safe",
     "Desactiva limitacion de red multimedia y optimiza TCP",
     ("reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' /v NetworkThrottlingIndex /t REG_DWORD /d 4294967295 /f; "
     "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' /v SystemResponsiveness /t REG_DWORD /d 0 /f; "
     "netsh.exe int tcp set global autotuninglevel=normal; netsh.exe int tcp set global rss=enabled"),
     ("reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' /v NetworkThrottlingIndex /t REG_DWORD /d 10 /f; "
     "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' /v SystemResponsiveness /t REG_DWORD /d 20 /f")),
    ("remove_bing", "Remove Microsoft Bing Integration", "Safe",
     "Desactiva busquedas web de Bing en Inicio y elimina apps de Bing",
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Search' /v BingSearchEnabled /t REG_DWORD /d 0 /f; "
     "reg.exe add 'HKCU\\Software\\Policies\\Microsoft\\Windows\\Explorer' /v DisableSearchBoxSuggestions /t REG_DWORD /d 1 /f; "
     "Get-AppxPackage -AllUsers *Bing* | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue"),
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Search' /v BingSearchEnabled /t REG_DWORD /d 1 /f; "
     "reg.exe delete 'HKCU\\Software\\Policies\\Microsoft\\Windows\\Explorer' /v DisableSearchBoxSuggestions /f")),
    ("remove_onedrive", "Remove OneDrive", "Caution",
     "Desinstala OneDrive, quita su inicio automatico y bloquea su reinstalacion",
     ("taskkill.exe /F /IM OneDrive.exe 2>$null | Out-Null; "
     "$od64 = \"$env:SystemRoot\\SysWOW64\\OneDriveSetup.exe\"; $od32 = \"$env:SystemRoot\\System32\\OneDriveSetup.exe\"; "
     "if (Test-Path $od64) { Start-Process $od64 '/uninstall' -Wait } elseif (Test-Path $od32) { Start-Process $od32 '/uninstall' -Wait }; "
     "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'OneDrive' -Force -ErrorAction SilentlyContinue; "
     "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive' /v DisableFileSyncNGSC /t REG_DWORD /d 1 /f"),
     "reg.exe delete 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive' /v DisableFileSyncNGSC /f"),
    ("ps7_default", "Set PowerShell 7 as Default", "Safe",
     "Fija PowerShell 7 como predeterminado en Windows Terminal (solo si ya esta instalado)",
     ("if (-not (Test-Path \"$env:ProgramFiles\\PowerShell\\7\\pwsh.exe\")) { Write-Host 'PowerShell 7 no instalado (no se usa winget para evitar reactivar Store).' -ForegroundColor Yellow } else { "
     "$wt = \"$env:LOCALAPPDATA\\Packages\\Microsoft.WindowsTerminal_8wekyb3d8bbwe\\LocalState\\settings.json\"; "
     "if (Test-Path $wt) { $j = Get-Content $wt -Raw | ConvertFrom-Json; $p = $j.profiles.list | Where-Object { $_.source -eq 'Windows.Terminal.PowershellCore' } | Select-Object -First 1; if ($p) { $j.defaultProfile = $p.guid; $j | ConvertTo-Json -Depth 20 | Set-Content $wt -Encoding UTF8 } } }"),
     "Write-Host 'Cambia el perfil predeterminado en Windows Terminal.'"),
    ("win32_priority", "Set Win32 Priority Separation", "Safe",
     "Prioriza apps en primer plano (Win32PrioritySeparation = 38 / 0x26)",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\PriorityControl' /v Win32PrioritySeparation /t REG_DWORD /d 38 /f",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\PriorityControl' /v Win32PrioritySeparation /t REG_DWORD /d 2 /f"),
    ("group_svchost", "Agrupar svchost.exe (menos identificadores)", "Safe",
     "Agrupa servicios en menos svchost.exe tras reiniciar (ahorra 2000-4000 handles sin desactivar nada)",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control' /v SvcHostSplitThresholdInKB /t REG_DWORD /d 67108864 /f",
     "reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control' /v SvcHostSplitThresholdInKB /t REG_DWORD /d 3670016 /f"),
    ("disable_search_web", "Desactivar Search Highlights y Busqueda Web", "Safe",
     "Reduce procesos msedgewebview2 de SearchHost manteniendo la busqueda local de Windows",
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\SearchSettings' /v IsDynamicSearchBoxEnabled /t REG_DWORD /d 0 /f; "
      "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' /v EnableDynamicContentInWSB /t REG_DWORD /d 0 /f; "
      "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' /v AllowCloudSearch /t REG_DWORD /d 0 /f; "
      "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' /v DisableWebSearch /t REG_DWORD /d 1 /f; "
      "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' /v ConnectedSearchUseWeb /t REG_DWORD /d 0 /f; "
      "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' /v ShowSyncProviderNotifications /t REG_DWORD /d 0 /f"),
     ("reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\SearchSettings' /v IsDynamicSearchBoxEnabled /t REG_DWORD /d 1 /f; "
      "reg.exe delete 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' /v DisableWebSearch /f; "
      "reg.exe delete 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' /v AllowCloudSearch /f")),
    ("block_searchhost", "Bloquear SearchHost.exe + WebView2 (Agresivo)", "Caution",
     "Elimina ~3900 handles y 480 MB RAM, pero desactiva la busqueda al pulsar tecla Windows (usa Everything)",
     "reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\SearchHost.exe' /v Debugger /t REG_SZ /d \"$env:windir\\System32\\systray.exe\" /f; taskkill.exe /F /IM SearchHost.exe /T 2>$null | Out-Null",
     "reg.exe delete 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\SearchHost.exe' /f"),
]


def get_item_impact(nombre, kind):
    low = nombre.lower()
    if low in IMPACT_MAP:
        return IMPACT_MAP[low]
    if low.startswith("vmic"):
        return "Solo necesario si Windows corre como maquina virtual Hyper-V"
    if low in TELEMETRY_LOW:
        return "Sin impacto en uso normal (telemetria, diagnostico o updater)"
    if kind == "task":
        return "Sin impacto en uso normal (tarea de telemetria o mantenimiento)"
    if kind == "reg":
        return "Bloquea telemetria, sugerencias o funciones en segundo plano"
    return "Impacto bajo / servicio opcional"


def get_service_category(nombre):
    low = nombre.lower()
    if low.startswith("vmic") or low == "hvhost":
        return "Hyper-V (VM)"
    for cat_name, names in CATEGORY_SETS:
        if low in names:
            return cat_name
    return "Sistema y Almacenamiento"


def get_net_sync_status():
    svcs = get_all_services()
    crit_down, opt_down, details = [], [], {}
    for name in CLOUD_SYNC_SERVICES:
        info = svcs.get(name.lower())
        is_run = bool(info and info[1] in (SERVICE_RUNNING, SERVICE_START_PENDING))
        reg_start = read_service_start(name)
        details[name] = (is_run, reg_start)
        if not is_run or reg_start != 2:
            (crit_down if name in CRITICAL_NET_SERVICES else opt_down).append(name)
    return (not crit_down and not opt_down), crit_down, opt_down, details


def is_appx_installed(patterns, is_onedrive, installed_set):
    if is_onedrive and is_onedrive_installed():
        return True
    return any(fnmatch.fnmatch(pkg, pat.lower()) for pat in patterns for pkg in installed_set)


def check_tweak_applied(tid):
    checks = {
        "hibernation": lambda: read_reg_dword(r"HKLM:\SYSTEM\CurrentControlSet\Control\Power", "HibernateEnabled") == 0,
        "fast_startup": lambda: read_reg_dword(r"HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled") == 0,
        "detailed_bsod": lambda: read_reg_dword(r"HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl", "DisplayParameters") == 1,
        "core_isolation": lambda: read_reg_dword(r"HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled") == 0,
        "gamebar": lambda: read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled") == 0 and read_reg_dword(r"HKCU:\System\GameConfigStore", "GameDVR_Enabled") == 0,
        "location": lambda: read_reg_dword(r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableLocation") == 1,
        "lockscreen_tips": lambda: read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "RotatingLockScreenOverlayEnabled") == 0,
        "mouse_accel": lambda: str(read_reg_value(r"HKCU:\Control Panel\Mouse", "MouseSpeed")) == "0",
        "recall": lambda: read_reg_dword(r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis") == 1,
        "taskbar_search": lambda: read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Search", "SearchboxTaskbarMode") == 0,
        "wifi_sense": lambda: read_reg_dword(r"HKLM:\SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowWiFiHotSpotReporting", "Value") == 0,
        "remove_edge": lambda: not os.path.exists(os.path.join(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"), "Microsoft", "Edge", "Application", "msedge.exe")),
        "dark_mode": lambda: read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme") == 0 and read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "SystemUsesLightTheme") == 0,
        "end_task_right_click": lambda: read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings", "TaskbarEndTask") == 1,
        "hags": lambda: read_reg_dword(r"HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode") == 2,
        "windowed_opt": lambda: "swapeffectupgradeenable=1" in str(read_reg_value(r"HKCU:\Software\Microsoft\DirectX\UserGpuPreferences", "DirectXUserGlobalSettings") or "").lower(),
        "hide_taskview_widgets": lambda: read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowTaskViewButton") == 0 and read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa") == 0,
        "menu_delay_zero": lambda: str(read_reg_value(r"HKCU:\Control Panel\Desktop", "MenuShowDelay")) == "0",
        "optimize_network": lambda: read_reg_dword(r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness") == 0,
        "remove_bing": lambda: read_reg_dword(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled") == 0 and read_reg_dword(r"HKCU:\Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions") == 1,
        "remove_onedrive": lambda: not is_onedrive_installed(),
        "ps7_default": lambda: os.path.exists(os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"), "PowerShell", "7", "pwsh.exe")),
        "win32_priority": lambda: read_reg_dword(r"HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation") == 38,
        "group_svchost": lambda: (read_reg_dword(r"HKLM:\SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB") or 0) >= 33554432,
        "disable_search_web": lambda: read_reg_dword(r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch") == 1,
        "block_searchhost": lambda: bool(read_reg_value(r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\SearchHost.exe", "Debugger")),
    }
    if tid in checks:
        return checks[tid]()
    if tid == "ultimate_perf":
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            out = subprocess.run(["powercfg.exe", "/getactivescheme"], check=False, capture_output=True, text=True, timeout=3, startupinfo=si).stdout.lower()
            return any(k in out for k in ("ultimate", "maximo", "e9a42b02"))
        except (OSError, subprocess.SubprocessError):
            return False
    return False

#Requires -RunAsAdministrator
$ErrorActionPreference = "SilentlyContinue"

function Invoke-AsSystem {
    param(
        [string]$TaskName,
        [string]$Command,
        [string]$Arguments
    )

    $action = New-ScheduledTaskAction -Execute $Command -Argument $Arguments
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 500
        $tempState = (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue).State
        if ($tempState -ne "Running") { break }
    }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
}

function Disable-TargetService {
    param(
        [string]$ServiceName,
        [ValidateSet("Disabled", "Manual")]
        [string]$StartupType = "Disabled"
    )

    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) { return "missing" }

    $startValue = if ($StartupType -eq "Manual") { 3 } else { 4 }
    $scStart = if ($StartupType -eq "Manual") { "demand" } else { "disabled" }
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    $regNative = "HKLM\SYSTEM\CurrentControlSet\Services\$ServiceName"
    $startAntes = if (Test-Path $regPath) { (Get-ItemProperty -Path $regPath -Name "Start" -ErrorAction SilentlyContinue).Start } else { $null }
    $necesitaCambio = ($svc.Status -ne "Stopped" -or $svc.StartType -ne $StartupType -or $startAntes -ne $startValue)

    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        sc.exe stop "$ServiceName" | Out-Null
    }
    Set-Service -Name $ServiceName -StartupType $StartupType -ErrorAction SilentlyContinue
    sc.exe config "$ServiceName" start= $scStart | Out-Null

    if ($StartupType -eq "Disabled") {
        sc.exe failure "$ServiceName" reset= 0 actions= "" | Out-Null
    }

    if (Test-Path $regPath) {
        Set-ItemProperty -Path $regPath -Name "Start" -Value $startValue -Type DWord -Force -ErrorAction SilentlyContinue
        if ($StartupType -eq "Disabled") {
            if ($null -ne (Get-ItemProperty -Path $regPath -Name "DelayedAutostart" -ErrorAction SilentlyContinue).DelayedAutostart) {
                Set-ItemProperty -Path $regPath -Name "DelayedAutostart" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
            }
            $triggerPath = Join-Path $regPath "TriggerInfo"
            if (Test-Path $triggerPath) {
                Remove-Item -Path $triggerPath -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        $startDespues = (Get-ItemProperty -Path $regPath -Name "Start" -ErrorAction SilentlyContinue).Start
        if ($startDespues -ne $startValue) {
            $cmdArgs = "/c reg add `"$regNative`" /v Start /t REG_DWORD /d $startValue /f"
            if ($StartupType -eq "Disabled") {
                $cmdArgs += " & reg add `"$regNative`" /v DelayedAutostart /t REG_DWORD /d 0 /f & reg delete `"$regNative\TriggerInfo`" /f"
            }
            Invoke-AsSystem -TaskName "TempHardenSvc" -Command "cmd.exe" -Arguments $cmdArgs
            $startDespues = (Get-ItemProperty -Path $regPath -Name "Start" -ErrorAction SilentlyContinue).Start
        }

        if ($startDespues -ne $startValue) {
            Write-Host "    [!] No se pudo fijar Start=$startValue para $ServiceName (actual: $startDespues)" -ForegroundColor Red
            return "failed"
        }
    }

    if ($necesitaCambio) {
        $accion = if ($StartupType -eq "Manual") { "En manual" } else { "Deshabilitado" }
        Write-Host "    - $accion`: $ServiceName" -ForegroundColor DarkGray
        return "changed"
    }
    return "already"
}

Write-Host "=================================================================" -ForegroundColor Yellow
Write-Host "  SCRIPT MAESTRO DE OPTIMIZACION, LIMPIEZA Y BLINDAJE - $($env:USERNAME.ToUpper())  " -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor Yellow

Write-Host "`n[1/7] Deshabilitando servicios de sistema innecesarios..." -ForegroundColor Cyan

$serviciosSistema = @(
    "DiagTrack", "dmwappushservice", "wuqisvc", "whesvc", "WerSvc", "wercplsupport",
    "DPS", "WdiServiceHost", "WdiSystemHost", "diagsvc", "TroubleshootingSvc", "PcaSvc", "wisvc",
    "MapsBroker", "lfsvc", "autotimesvc", "WwanSvc", "McmSvc", "SmsRouter",
    "PhoneSvc", "TapiSrv", "SCardSvr", "ScDeviceEnum", "SCPolicySvc", "SensorDataService",
    "SensorService", "SensrSvc", "SEMgrSvc", "WbioSrvc", "fhsvc", "SDRSVC", "WMPNetworkSvc",
    "workfolderssvc", "shpamsvc", "RemoteRegistry", "AxInstSV", "wcncsvc",
    "CDPSvc", "WalletService", "WpcMonSvc", "WSAIFabricSvc", "PushToInstall",
    "XblAuthManager", "XblGameSave", "XboxGipSvc", "XboxNetApiSvc",
    "TrkWks", "SysMain", "DusmSvc", "LMS",
    "DoSvc", "InventorySvc",
    "WinRM", "TermService", "SessionEnv", "UmRdpService", "Netlogon", "SNMPTrap", "refsdedupsvc",
    "ADPSvc", "EntAppSvc", "DmEnrollmentSvc", "iaStorAfsService",
    "vmicvss", "vmicvmsession", "vmictimesync", "vmicshutdown", "vmicrdv",
    "vmickvpexchange", "vmicheartbeat", "vmicguestinterface",
    "embeddedmode", "dcsvc", "CertPropSvc", "DsSvc", "icssvc",
    "SSDPSRV", "upnphost", "FDResPub", "fdPHost", "lmhosts",
    "igfxCUIService2.0.0.0", "LibreOfficeMaintenance", "FvSvc", "FMAPOService", "DolbyDAXAPI",
    "WSearch", "Spooler", "PrintNotify", "Fax",
    "jhi_service", "cplspcon", "Intel(R) TPM Provisioning Service", "iphlpsvc", "LanmanServer", "ShellHWDetection",
    "HvHost", "DisplayEnhancementService", "WpnService", "PolicyAgent",
    "cphs", "Intel(R) Capability Licensing Service TCP IP Interface"
)

$serviciosSistemaWildcard = @("*IGCC*", "GoogleUpdater*")
$serviciosManual = @("wlidsvc", "FMService*", "GameInputRedistService", "BthAvctpSvc", "InstallService", "StorSvc", "RmSvc", "UsoSvc", "GoogleChromeElevationService")

$sistCambios = 0
$sistYaOk = 0
foreach ($srv in $serviciosSistema) {
    $res = Disable-TargetService -ServiceName $srv
    if ($res -eq "changed") { $sistCambios++ }
    elseif ($res -eq "already") { $sistYaOk++ }
}
foreach ($pattern in $serviciosSistemaWildcard) {
    Get-Service -Name $pattern -ErrorAction SilentlyContinue | ForEach-Object {
        $res = Disable-TargetService -ServiceName $_.Name
        if ($res -eq "changed") { $sistCambios++ }
        elseif ($res -eq "already") { $sistYaOk++ }
    }
}
$manCambios = 0
$manYaOk = 0
foreach ($pattern in $serviciosManual) {
    Get-Service -Name $pattern -ErrorAction SilentlyContinue | ForEach-Object {
        $res = Disable-TargetService -ServiceName $_.Name -StartupType Manual
        if ($res -eq "changed") { $manCambios++ }
        elseif ($res -eq "already") { $manYaOk++ }
    }
}
Write-Host " -> Servicios de sistema procesados ($sistCambios deshabilitados, $sistYaOk ya deshabilitados; $manCambios en manual, $manYaOk ya en manual)." -ForegroundColor Green

Write-Host "`n[2/7] Bloqueando servicios de usuario y plantillas base..." -ForegroundColor Cyan

$serviciosUsuario = @(
    "CDPUserSvc", "CloudBackupRestoreSvc", "OneSyncSvc", "PimIndexMaintenanceSvc",
    "UnistoreSvc", "UserDataSvc", "MessagingService", "PenService", "BcastDVRUserService",
    "PrintWorkflowUserSvc", "WpnUserService", "cbdhsvc", "NPSMSvc"
)

$usrCambios = 0
$plantillasCambios = 0
foreach ($usrSrv in $serviciosUsuario) {
    Get-Service -Name "$usrSrv*" | ForEach-Object {
        $res = Disable-TargetService -ServiceName $_.Name
        if ($res -eq "changed") { $usrCambios++ }
    }
    $templateReg = "HKLM:\SYSTEM\CurrentControlSet\Services\$usrSrv"
    if (Test-Path $templateReg) {
        $props = Get-ItemProperty -Path $templateReg -ErrorAction SilentlyContinue
        $startActual = $props.Start
        $flagsActual = $props.UserServiceFlags
        if ($startActual -ne 4 -or ($null -ne $flagsActual -and $flagsActual -ne 0)) {
            Set-ItemProperty -Path $templateReg -Name "Start" -Value 4 -Type DWord -Force -ErrorAction SilentlyContinue
            if ($null -ne $flagsActual) {
                Set-ItemProperty -Path $templateReg -Name "UserServiceFlags" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
            }
            $propsAfter = Get-ItemProperty -Path $templateReg -ErrorAction SilentlyContinue
            if ($propsAfter.Start -ne 4 -or ($null -ne $flagsActual -and $propsAfter.UserServiceFlags -ne 0)) {
                $regNative = "HKLM\SYSTEM\CurrentControlSet\Services\$usrSrv"
                $cmdArgs = "/c reg add `"$regNative`" /v Start /t REG_DWORD /d 4 /f"
                if ($null -ne $flagsActual) {
                    $cmdArgs += " & reg add `"$regNative`" /v UserServiceFlags /t REG_DWORD /d 0 /f"
                }
                Invoke-AsSystem -TaskName "TempHardenUsrTpl" -Command "cmd.exe" -Arguments $cmdArgs
            }
            Write-Host "    - Plantilla bloqueada: $usrSrv" -ForegroundColor DarkGray
            $plantillasCambios++
        }
    }
}
Write-Host " -> Servicios de usuario y plantillas bloqueados ($usrCambios servicios, $plantillasCambios plantillas)." -ForegroundColor Green

Write-Host "`n[3/7] Eliminando servicios obsoletos/updater de Edge..." -ForegroundColor Cyan

$serviciosEliminar = @("RetailDemo", "edgeupdate", "edgeupdatem")
$eliminados = 0
foreach ($delSrv in $serviciosEliminar) {
    if (Get-Service -Name $delSrv) {
        Disable-TargetService -ServiceName $delSrv | Out-Null
        sc.exe delete $delSrv | Out-Null
        Write-Host "    - Eliminado: $delSrv" -ForegroundColor DarkGray
        $eliminados++
    }
}
if ($eliminados -eq 0) {
    Write-Host " -> Ningun servicio obsoleto encontrado (ya eliminados)." -ForegroundColor Green
} else {
    Write-Host " -> Servicios eliminados: $eliminados." -ForegroundColor Green
}

Write-Host "`n[4/7] Deshabilitando tareas programadas de telemetria y updaters..." -ForegroundColor Cyan

$rutasTareas = @(
    "\Microsoft\Windows\Application Experience\",
    "\Microsoft\Windows\Autochk\",
    "\Microsoft\Windows\Customer Experience Improvement Program\",
    "\Microsoft\Windows\DiskDiagnostic\",
    "\Microsoft\Windows\Feedback\Siuf\",
    "\Microsoft\Windows\Maintenance\",
    "\Microsoft\Windows\PI\",
    "\Microsoft\Windows\Power Efficiency Diagnostics\",
    "\Microsoft\Windows\Windows Error Reporting\",
    "\Microsoft\Windows\CloudExperienceHost\",
    "\Microsoft\Windows\Diagnosis\",
    "\Microsoft\Windows\CrossDevice\",
    "\Microsoft\Windows\WindowsStore\",
    "\Microsoft\Windows\InstallService\"
)

$tareasIndividuales = @(
    @{ Path = "\Microsoft\Windows\NetTrace\"; Name = "GatherNetworkInfo" },
    @{ Path = "\Microsoft\Windows\Device Information\"; Name = "Device" },
    @{ Path = "\Microsoft\Windows\Device Information\"; Name = "Device User" },
    @{ Path = "\Microsoft\Windows\Maps\"; Name = "MapsToastTask" },
    @{ Path = "\Microsoft\Windows\Maps\"; Name = "MapsUpdateTask" },
    @{ Path = "\Microsoft\Windows\AppID\"; Name = "SmartScreenSpecific" },
    @{ Path = "\Microsoft\Windows\RetailDemo\"; Name = "CleanupOfflineContent" },
    @{ Path = "\Microsoft\XblGameSave\"; Name = "XblGameSaveTask" }
)

function Test-TargetTask {
    param($Task)

    if ($rutasTareas -contains $Task.TaskPath) { return $true }
    foreach ($item in $tareasIndividuales) {
        if ($Task.TaskPath -eq $item.Path -and $Task.TaskName -eq $item.Name) { return $true }
    }
    if ($Task.TaskName -like "MicrosoftEdgeUpdate*" -or $Task.TaskName -like "GoogleUpdate*" -or $Task.TaskName -like "GoogleUpdater*" -or $Task.TaskName -like "*SoftLanding*" -or $Task.TaskPath -like "*SoftLanding*" -or $Task.TaskName -like "Opera*Autoupdate*") {
        return $true
    }
    if ($Task.Actions | Where-Object { $_.Execute -like "*SoftLandingTask*" }) {
        return $true
    }
    return $false
}

$todasLasTareas = Get-ScheduledTask -ErrorAction SilentlyContinue
$tareasDeshabilitadas = 0
foreach ($t in $todasLasTareas) {
    if ($t.State -ne "Disabled" -and (Test-TargetTask -Task $t)) {
        Disable-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue | Out-Null
        Write-Host "    - Deshabilitada: $($t.TaskPath)$($t.TaskName)" -ForegroundColor DarkGray
        $tareasDeshabilitadas++
    }
}

$sdbTask = $todasLasTareas | Where-Object { $_.TaskPath -eq "\Microsoft\Windows\Application Experience\" -and $_.TaskName -eq "SdbinstMergeDbTask" } | Select-Object -First 1
if ($sdbTask -and $sdbTask.State -ne "Disabled") {
    Invoke-AsSystem -TaskName "TempDisableSdb" -Command "schtasks.exe" -Arguments '/Change /TN "\Microsoft\Windows\Application Experience\SdbinstMergeDbTask" /Disable'
    Write-Host "    - Deshabilitada (SYSTEM): \Microsoft\Windows\Application Experience\SdbinstMergeDbTask" -ForegroundColor DarkGray
    $tareasDeshabilitadas++
}
Write-Host " -> Tareas programadas deshabilitadas ($tareasDeshabilitadas nuevas)." -ForegroundColor Green

Write-Host "`n[5/7] Aplicando politicas de Registro contra Windows Update..." -ForegroundColor Cyan

$politicas = @(
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"; Name = "AllowTelemetry"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"; Name = "DoNotShowFeedbackNotifications"; Value = 1 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat"; Name = "AITEnable"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat"; Name = "DisableInventory"; Value = 1 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"; Name = "EnableCdp"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"; Name = "EnableCrossDeviceResume"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"; Name = "PublishUserActivities"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"; Name = "UploadUserActivities"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot"; Name = "TurnOffWindowsCopilot"; Value = 1 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"; Name = "DisableWindowsConsumerFeatures"; Value = 1 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore"; Name = "AutoDownload"; Value = 2 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications"; Name = "GlobalUserDisabled"; Value = 1 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search"; Name = "BackgroundAppGlobalToggle"; Value = 0 },
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl"; Name = "DisplayParameters"; Value = 1 },
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"; Name = "Enabled"; Value = 0 },
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power"; Name = "HiberbootEnabled"; Value = 0 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR"; Name = "AppCaptureEnabled"; Value = 0 },
    @{ Path = "HKCU:\System\GameConfigStore"; Name = "GameDVR_Enabled"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR"; Name = "AllowGameDVR"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors"; Name = "DisableLocation"; Value = 1 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"; Name = "RotatingLockScreenOverlayEnabled"; Value = 0 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"; Name = "SubscribedContent-338387Enabled"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI"; Name = "DisableAIDataAnalysis"; Value = 1 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI"; Name = "AllowRecallEnablement"; Value = 0 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search"; Name = "SearchboxTaskbarMode"; Value = 0 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search"; Name = "BingSearchEnabled"; Value = 0 },
    @{ Path = "HKCU:\Software\Policies\Microsoft\Windows\Explorer"; Name = "DisableSearchBoxSuggestions"; Value = 1 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"; Name = "AppsUseLightTheme"; Value = 0 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"; Name = "SystemUsesLightTheme"; Value = 0 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings"; Name = "TaskbarEndTask"; Value = 1 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"; Name = "ShowTaskViewButton"; Value = 0 },
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers"; Name = "HwSchMode"; Value = 2 },
    @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"; Name = "SystemResponsiveness"; Value = 0 },
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl"; Name = "Win32PrioritySeparation"; Value = 38 },
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control"; Name = "SvcHostSplitThresholdInKB"; Value = 67108864 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\SearchSettings"; Name = "IsDynamicSearchBoxEnabled"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"; Name = "EnableDynamicContentInWSB"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"; Name = "AllowCloudSearch"; Value = 0 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"; Name = "DisableWebSearch"; Value = 1 },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"; Name = "ConnectedSearchUseWeb"; Value = 0 },
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"; Name = "ShowSyncProviderNotifications"; Value = 0 }
)

$polAplicadas = 0
$polYaOk = 0
foreach ($pol in $politicas) {
    $regNative = $pol.Path -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\'
    $valActual = if (Test-Path $pol.Path) { (Get-ItemProperty -Path $pol.Path -Name $pol.Name -ErrorAction SilentlyContinue).$($pol.Name) } else { $null }
    if ($valActual -ne $pol.Value) {
        if (-not (Test-Path $pol.Path)) {
            New-Item -Path $pol.Path -Force -ErrorAction SilentlyContinue | Out-Null
        }
        Set-ItemProperty -Path $pol.Path -Name $pol.Name -Value $pol.Value -Type DWord -Force -ErrorAction SilentlyContinue
        $valDespues = if (Test-Path $pol.Path) { (Get-ItemProperty -Path $pol.Path -Name $pol.Name -ErrorAction SilentlyContinue).$($pol.Name) } else { $null }
        if ($valDespues -ne $pol.Value) {
            reg.exe add "$regNative" /v "$($pol.Name)" /t REG_DWORD /d $($pol.Value) /f | Out-Null
            $valDespues = if (Test-Path $pol.Path) { (Get-ItemProperty -Path $pol.Path -Name $pol.Name -ErrorAction SilentlyContinue).$($pol.Name) } else { $null }
        }
        if ($valDespues -ne $pol.Value -and $regNative -like 'HKLM\*') {
            Invoke-AsSystem -TaskName "TempHardenPol" -Command "reg.exe" -Arguments "add `"$regNative`" /v `"$($pol.Name)`" /t REG_DWORD /d $($pol.Value) /f"
            $valDespues = if (Test-Path $pol.Path) { (Get-ItemProperty -Path $pol.Path -Name $pol.Name -ErrorAction SilentlyContinue).$($pol.Name) } else { $null }
        }
        if ($valDespues -eq $pol.Value) {
            Write-Host "    - Aplicada: $($pol.Name) = $($pol.Value)" -ForegroundColor DarkGray
            $polAplicadas++
        } else {
            Write-Host "    [!] No se pudo aplicar politica: $($pol.Name) en $regNative" -ForegroundColor Red
        }
    } else {
        $polYaOk++
    }
}
$procesosFondo = @("StoreExperienceHost", "SoftLandingTask", "SearchIndexer")
foreach ($pf in $procesosFondo) {
    $proc = Get-Process -Name $pf -ErrorAction SilentlyContinue
    if ($proc) {
        $proc | Stop-Process -Force -ErrorAction SilentlyContinue
        Write-Host "    - Proceso detenido: $pf" -ForegroundColor DarkGray
    }
}

# Ajustes adicionales de energia, raton, ubicacion, Wi-Fi Sense y Recall
powercfg.exe /h off 2>$null | Out-Null
$ultPlan = powercfg.exe /list | Select-String -Pattern '([0-9a-f\-]{36}).*(Ultimate Performance|Maximo rendimiento|Rendimiento maximo)'
if (-not $ultPlan) {
    powercfg.exe -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61 2>$null | Out-Null
    $ultPlan = powercfg.exe /list | Select-String -Pattern '([0-9a-f\-]{36}).*(Ultimate Performance|Maximo rendimiento|Rendimiento maximo)'
}
if ($ultPlan -and $ultPlan.Matches.Count -gt 0) {
    $ultGuid = $ultPlan.Matches[0].Groups[1].Value
    powercfg.exe /setactive $ultGuid 2>$null | Out-Null
    Write-Host "    - Plan de energia activado: Ultimate Performance ($ultGuid)" -ForegroundColor DarkGray
}
reg.exe add "HKCU\Control Panel\Mouse" /v MouseSpeed /t REG_SZ /d 0 /f | Out-Null
reg.exe add "HKCU\Control Panel\Mouse" /v MouseThreshold1 /t REG_SZ /d 0 /f | Out-Null
reg.exe add "HKCU\Control Panel\Mouse" /v MouseThreshold2 /t REG_SZ /d 0 /f | Out-Null
reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location" /v Value /t REG_SZ /d Deny /f | Out-Null
reg.exe add "HKLM\SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowWiFiHotSpotReporting" /v Value /t REG_DWORD /d 0 /f | Out-Null
reg.exe add "HKLM\SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowAutoConnectToWiFiSenseHotspots" /v Value /t REG_DWORD /d 0 /f | Out-Null
reg.exe add "HKCU\Control Panel\Desktop" /v MenuShowDelay /t REG_SZ /d 0 /f | Out-Null
reg.exe add "HKCU\Software\Microsoft\DirectX\UserGpuPreferences" /v DirectXUserGlobalSettings /t REG_SZ /d "SwapEffectUpgradeEnable=1;" /f | Out-Null
reg.exe add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" /v NetworkThrottlingIndex /t REG_DWORD /d 4294967295 /f | Out-Null
netsh.exe int tcp set global autotuninglevel=normal 2>$null | Out-Null
netsh.exe int tcp set global rss=enabled 2>$null | Out-Null
dism.exe /Online /Disable-Feature /FeatureName:Recall /NoRestart 2>$null | Out-Null

Write-Host " -> Politicas de Registro blindadas ($polAplicadas aplicadas, $polYaOk ya activas)." -ForegroundColor Green

Write-Host "`n[6/7] Eliminando y bloqueando Widgets de Windows 11..." -ForegroundColor Cyan

$widgetProcesos = @("WidgetBoard", "Widgets", "WidgetService")
foreach ($wp in $widgetProcesos) {
    $proc = Get-Process -Name $wp -ErrorAction SilentlyContinue
    if ($proc) {
        Stop-Process -Name $wp -Force -ErrorAction SilentlyContinue
        Write-Host "    - Proceso detenido: $wp" -ForegroundColor DarkGray
    }
}

$widgetPkgs = Get-AppxPackage -AllUsers *WebExperience* -ErrorAction SilentlyContinue
foreach ($pkg in $widgetPkgs) {
    try {
        Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop
        Write-Host "    - Paquete eliminado: $($pkg.Name)" -ForegroundColor DarkGray
    } catch {
        Write-Host "    [!] Error al eliminar $($pkg.Name): $($_.Exception.Message)" -ForegroundColor Red
    }
}

$widgetProvPkgs = Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.PackageName -like "*WebExperience*" }
foreach ($ppkg in $widgetProvPkgs) {
    try {
        Remove-AppxProvisionedPackage -Online -PackageName $ppkg.PackageName -ErrorAction Stop | Out-Null
        Write-Host "    - Paquete aprovisionado eliminado: $($ppkg.PackageName)" -ForegroundColor DarkGray
    } catch {
        Write-Host "    [!] Error al eliminar aprovisionado $($ppkg.PackageName): $($_.Exception.Message)" -ForegroundColor Red
    }
}

$advPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
if (-not (Test-Path $advPath)) {
    New-Item -Path $advPath -Force | Out-Null
}
$taskbarDaActual = (Get-ItemProperty -Path $advPath -Name "TaskbarDa" -ErrorAction SilentlyContinue).TaskbarDa
if ($taskbarDaActual -ne 0) {
    Set-ItemProperty -Path $advPath -Name "TaskbarDa" -Value 0 -Type DWord -Force
    Write-Host "    - Ocultado en barra de tareas: TaskbarDa = 0" -ForegroundColor DarkGray
}

$ifeoBase = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
$ifeoDebugger = "$env:windir\System32\systray.exe"
$widgetExes = @("WidgetBoard.exe", "Widgets.exe", "WidgetService.exe", "CrossDeviceResume.exe")
foreach ($exe in $widgetExes) {
    $exeKey = Join-Path $ifeoBase $exe
    if (-not (Test-Path $exeKey)) {
        New-Item -Path $exeKey -Force | Out-Null
    }
    $dbgActual = (Get-ItemProperty -Path $exeKey -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
    if ($dbgActual -ne $ifeoDebugger) {
        Set-ItemProperty -Path $exeKey -Name "Debugger" -Value $ifeoDebugger -Type String -Force
        Write-Host "    - Bloqueo IFEO aplicado: $exe" -ForegroundColor DarkGray
    }
}
Write-Host " -> Widgets de Windows 11 deshabilitados y bloqueados." -ForegroundColor Green

Write-Host "`n[7/7] Limpiando integracion de WinRAR y reiniciando Explorador..." -ForegroundColor Cyan

$winrarProc = Get-Process -Name "WinRAR" -ErrorAction SilentlyContinue
if ($winrarProc) {
    taskkill.exe /F /IM WinRAR.exe /T 2>$null | Out-Null
    Stop-Process -Name "WinRAR" -Force -ErrorAction SilentlyContinue
    Write-Host "    - Proceso detenido: WinRAR" -ForegroundColor DarkGray
}

$runPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($path in $runPaths) {
    if (Test-Path $path) {
        $props = (Get-ItemProperty -Path $path).PSObject.Properties | Where-Object { $_.Value -match "WinRAR" }
        foreach ($prop in $props) {
            Remove-ItemProperty -Path $path -Name $prop.Name -Force -ErrorAction SilentlyContinue
            Write-Host "    - Inicio eliminado: $($prop.Name)" -ForegroundColor DarkGray
        }
    }
}

$shellPaths = @(
    "HKLM:\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\WinRAR",
    "HKLM:\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\WinRAR32",
    "HKLM:\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers\WinRAR",
    "HKLM:\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers\WinRAR32",
    "HKLM:\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers\WinRAR",
    "HKLM:\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers\WinRAR32",
    "HKLM:\SOFTWARE\Classes\Folder\shellex\DragDropHandlers\WinRAR",
    "HKLM:\SOFTWARE\Classes\Folder\shellex\DragDropHandlers\WinRAR32",
    "HKLM:\SOFTWARE\Classes\Directory\shellex\DragDropHandlers\WinRAR",
    "HKLM:\SOFTWARE\Classes\Directory\shellex\DragDropHandlers\WinRAR32",
    "HKLM:\SOFTWARE\Classes\Drive\shellex\DragDropHandlers\WinRAR",
    "HKLM:\SOFTWARE\Classes\Drive\shellex\DragDropHandlers\WinRAR32",
    "HKLM:\SOFTWARE\Classes\*\shellex\PropertySheetHandlers\WinRAR",
    "HKLM:\SOFTWARE\Classes\*\shellex\PropertySheetHandlers\WinRAR32"
)

$blockedRegPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked"
if (-not (Test-Path $blockedRegPath)) {
    New-Item -Path $blockedRegPath -Force | Out-Null
}

foreach ($sp in $shellPaths) {
    if (Test-Path $sp) {
        $clsid = (Get-ItemProperty -Path $sp -ErrorAction SilentlyContinue).'(default)'
        if ($clsid -match '^\{[0-9A-Fa-f\-]+\}$') {
            New-ItemProperty -Path $blockedRegPath -Name $clsid -Value "WinRAR Shell Extension Blocked" -PropertyType String -Force | Out-Null
            Write-Host "    - CLSID bloqueado: $clsid" -ForegroundColor DarkGray
        }
        Remove-Item -Path $sp -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "    - Shell eliminado: $sp" -ForegroundColor DarkGray
    }
}

$winrarJob = Start-Job -ScriptBlock {
    Get-AppxPackage -Name "*WinRAR*" -AllUsers -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-AppxPackage -Package $_.PackageFullName -AllUsers -ErrorAction SilentlyContinue
        $_.Name
    }
}
if (Wait-Job -Job $winrarJob -Timeout 10) {
    $removedWinrarPkgs = Receive-Job -Job $winrarJob -ErrorAction SilentlyContinue
    foreach ($pkgName in $removedWinrarPkgs) {
        Write-Host "    - Paquete eliminado: $pkgName" -ForegroundColor DarkGray
    }
} else {
    Write-Host "    - Omitida consulta Appx de WinRAR (tiempo de espera agotado)." -ForegroundColor DarkGray
}
Remove-Job -Job $winrarJob -Force -ErrorAction SilentlyContinue

$winlogonPath = "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
if (-not (Test-Path $winlogonPath)) {
    New-Item -Path $winlogonPath -Force | Out-Null
}
$restartAppsActual = (Get-ItemProperty -Path $winlogonPath -Name "RestartApps" -ErrorAction SilentlyContinue).RestartApps
if ($restartAppsActual -ne 0) {
    Set-ItemProperty -Path $winlogonPath -Name "RestartApps" -Value 0 -Type DWord -Force
    Write-Host "    - Restauracion de apps desactivada: RestartApps = 0" -ForegroundColor DarkGray
}

if (Get-Process -Name "explorer" -ErrorAction SilentlyContinue) {
    Stop-Process -Name "explorer" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    if (-not (Get-Process -Name "explorer" -ErrorAction SilentlyContinue)) {
        Start-Process "explorer.exe"
    }
    Write-Host "    - Explorador de archivos reiniciado." -ForegroundColor DarkGray
}
Write-Host " -> Integracion de WinRAR limpiada y Explorador reiniciado." -ForegroundColor Green

Write-Host "`n=================================================================" -ForegroundColor Yellow
Write-Host "                    AUDITORIA FINAL DE ESTADO                    " -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor Yellow

$fallosServicios = @()
foreach ($srv in ($serviciosSistema + $serviciosEliminar)) {
    $s = Get-Service -Name $srv -ErrorAction SilentlyContinue
    if ($s) {
        $regStart = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)" -Name "Start" -ErrorAction SilentlyContinue).Start
        if ($s.Status -eq "Running" -or $s.StartType -ne "Disabled" -or $regStart -ne 4) {
            $fallosServicios += [PSCustomObject]@{ Tipo = "Sistema"; Nombre = $s.Name; Estado = $s.Status; Inicio = $s.StartType; RegStart = $regStart }
        }
    }
}
foreach ($pattern in $serviciosSistemaWildcard) {
    Get-Service -Name $pattern -ErrorAction SilentlyContinue | ForEach-Object {
        $regStart = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)" -Name "Start" -ErrorAction SilentlyContinue).Start
        if ($_.Status -eq "Running" -or $_.StartType -ne "Disabled" -or $regStart -ne 4) {
            $fallosServicios += [PSCustomObject]@{ Tipo = "Sistema"; Nombre = $_.Name; Estado = $_.Status; Inicio = $_.StartType; RegStart = $regStart }
        }
    }
}
foreach ($pattern in $serviciosManual) {
    Get-Service -Name $pattern -ErrorAction SilentlyContinue | ForEach-Object {
        $regStart = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)" -Name "Start" -ErrorAction SilentlyContinue).Start
        if ($_.Status -eq "Running" -or $_.StartType -ne "Manual" -or $regStart -ne 3) {
            $fallosServicios += [PSCustomObject]@{ Tipo = "Manual"; Nombre = $_.Name; Estado = $_.Status; Inicio = $_.StartType; RegStart = $regStart }
        }
    }
}
foreach ($usrSrv in $serviciosUsuario) {
    Get-Service -Name "$usrSrv*" -ErrorAction SilentlyContinue | ForEach-Object {
        $regStart = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)" -Name "Start" -ErrorAction SilentlyContinue).Start
        if ($_.Status -eq "Running" -or $_.StartType -ne "Disabled" -or $regStart -ne 4) {
            $fallosServicios += [PSCustomObject]@{ Tipo = "Usuario"; Nombre = $_.Name; Estado = $_.Status; Inicio = $_.StartType; RegStart = $regStart }
        }
    }
    $tplReg = "HKLM:\SYSTEM\CurrentControlSet\Services\$usrSrv"
    if (Test-Path $tplReg) {
        $tplStart = (Get-ItemProperty -Path $tplReg -Name "Start" -ErrorAction SilentlyContinue).Start
        if ($tplStart -ne 4) {
            $fallosServicios += [PSCustomObject]@{ Tipo = "Plantilla"; Nombre = $usrSrv; Estado = "N/A"; Inicio = "Template"; RegStart = $tplStart }
        }
    }
}

$fallosTareas = @()
$todasLasTareasAudit = Get-ScheduledTask -ErrorAction SilentlyContinue
foreach ($t in $todasLasTareasAudit) {
    if ($t.State -ne "Disabled" -and (Test-TargetTask -Task $t)) {
        $fallosTareas += [PSCustomObject]@{ Ruta = $t.TaskPath; Tarea = $t.TaskName; Estado = $t.State }
    }
}

$fallosPoliticas = @()
foreach ($pol in $politicas) {
    $val = $null
    if (Test-Path $pol.Path) {
        $val = (Get-ItemProperty -Path $pol.Path -Name $pol.Name).$($pol.Name)
    }
    if ($val -ne $pol.Value) {
        $fallosPoliticas += [PSCustomObject]@{ Politica = $pol.Name; Esperado = $pol.Value; Actual = $val }
    }
}

$fallosWidgets = @()
if (((Get-ItemProperty -Path $advPath -Name "TaskbarDa" -ErrorAction SilentlyContinue).TaskbarDa) -ne 0) {
    $fallosWidgets += [PSCustomObject]@{ Elemento = "TaskbarDa"; Estado = "No es 0" }
}
foreach ($exe in $widgetExes) {
    $exeKey = Join-Path $ifeoBase $exe
    $dbgVal = (Get-ItemProperty -Path $exeKey -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
    if ($dbgVal -ne $ifeoDebugger) {
        $fallosWidgets += [PSCustomObject]@{ Elemento = "IFEO $exe"; Estado = "Sin bloqueo" }
    }
}
$pkgsRestantes = Get-AppxPackage -AllUsers *WebExperience* -ErrorAction SilentlyContinue
foreach ($pkg in $pkgsRestantes) {
    $fallosWidgets += [PSCustomObject]@{ Elemento = $pkg.Name; Estado = "Paquete aun presente" }
}

$fallosWinRAR = @()
foreach ($sp in $shellPaths) {
    if (Test-Path $sp) {
        $fallosWinRAR += [PSCustomObject]@{ Elemento = $sp; Estado = "Clave aun presente" }
    }
}
if (((Get-ItemProperty -Path $winlogonPath -Name "RestartApps" -ErrorAction SilentlyContinue).RestartApps) -ne 0) {
    $fallosWinRAR += [PSCustomObject]@{ Elemento = "RestartApps"; Estado = "No es 0" }
}

if ($fallosServicios.Count -eq 0) {
    Write-Host "[OK] 100% de los servicios objetivo estan detenidos, deshabilitados o eliminados." -ForegroundColor Green
} else {
    Write-Host "[ALERTA] Servicios activos o no deshabilitados:" -ForegroundColor Red
    $fallosServicios | Format-Table -AutoSize
}

if ($fallosTareas.Count -eq 0) {
    Write-Host "[OK] 100% de las tareas programadas objetivo estan deshabilitadas." -ForegroundColor Green
} else {
    Write-Host "[ALERTA] Tareas programadas aun activas:" -ForegroundColor Red
    $fallosTareas | Format-Table -AutoSize
}

if ($fallosPoliticas.Count -eq 0) {
    Write-Host "[OK] 100% de las politicas de Registro estan aplicadas correctamente." -ForegroundColor Green
} else {
    Write-Host "[ALERTA] Politicas de Registro no aplicadas:" -ForegroundColor Red
    $fallosPoliticas | Format-Table -AutoSize
}

if ($fallosWidgets.Count -eq 0) {
    Write-Host "[OK] Widgets eliminados y bloqueados (TaskbarDa, IFEO y WebExperience)." -ForegroundColor Green
} else {
    Write-Host "[ALERTA] Elementos de Widgets pendientes:" -ForegroundColor Red
    $fallosWidgets | Format-Table -AutoSize
}

if ($fallosWinRAR.Count -eq 0) {
    Write-Host "[OK] Integracion de WinRAR limpiada y RestartApps desactivado." -ForegroundColor Green
} else {
    Write-Host "[ALERTA] Elementos de WinRAR/Winlogon pendientes:" -ForegroundColor Red
    $fallosWinRAR | Format-Table -AutoSize
}

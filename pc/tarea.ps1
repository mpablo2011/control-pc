# Crea la tarea que abre Control PC apenas alguien inicia sesion (lo ejecuta el instalador).
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'ControlPC.exe'
try {
    $accion = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $PSScriptRoot
    $disparo = New-ScheduledTaskTrigger -AtLogOn
    # S-1-5-32-545 = grupo Usuarios: corre en la sesion de quien entra, sin permisos de administrador
    $quien = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
    $ajustes = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName 'Control PC' -Action $accion -Trigger $disparo -Principal $quien -Settings $ajustes -Force | Out-Null
} catch {
    # Si no se puede crear la tarea, queda el acceso de la carpeta Inicio
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonStartup')) 'Control PC.lnk'))
    $s.TargetPath = $exe
    $s.Save()
}

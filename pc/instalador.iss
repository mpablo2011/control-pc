[Setup]
AppName=Control PC
AppVersion=2.2
AppPublisher=Pablo Maroli
DefaultDirName={autopf}\ControlPC
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=salida
OutputBaseFilename=ControlPC-Instalador
SetupIconFile=icono.ico
UninstallDisplayIcon={app}\ControlPC.exe
CloseApplications=force

[Languages]
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
es.Vincular=Abrir y vincular el celular
en.Vincular=Open and pair your phone

[Files]
Source: "dist\ControlPC.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "tarea.ps1"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
Type: files; Name: "{commonstartup}\Control PC.lnk"

[Icons]
Name: "{autoprograms}\Control PC"; Filename: "{app}\ControlPC.exe"; Parameters: "--vincular"

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tarea.ps1"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""Control PC"""; Flags: runhidden
; Quita las reglas que Windows haya creado para el programa, para que quede solo la siguiente
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=all program=""{app}\ControlPC.exe"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""Control PC"" dir=in action=allow protocol=TCP localport=8766 remoteip=localsubnet profile=any program=""{app}\ControlPC.exe"""; Flags: runhidden
Filename: "{app}\ControlPC.exe"; Parameters: "--vincular"; Description: "{cm:Vincular}"; Flags: nowait postinstall runasoriginaluser skipifsilent

[UninstallDelete]
Type: files; Name: "{commonstartup}\Control PC.lnk"

[UninstallRun]
Filename: "schtasks"; Parameters: "/delete /tn ""Control PC"" /f"; Flags: runhidden; RunOnceId: "tarea"
Filename: "taskkill"; Parameters: "/f /im ControlPC.exe"; Flags: runhidden; RunOnceId: "cerrar"
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""Control PC"""; Flags: runhidden; RunOnceId: "firewall"

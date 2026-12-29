[Setup]
AppName=Control PC
AppVersion=2.0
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

[Icons]
Name: "{autoprograms}\Control PC"; Filename: "{app}\ControlPC.exe"; Parameters: "--vincular"
Name: "{commonstartup}\Control PC"; Filename: "{app}\ControlPC.exe"

[Run]
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""Control PC"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=""Control PC"" dir=in action=allow protocol=TCP localport=8766 remoteip=localsubnet profile=private program=""{app}\ControlPC.exe"""; Flags: runhidden
Filename: "{app}\ControlPC.exe"; Parameters: "--vincular"; Description: "{cm:Vincular}"; Flags: nowait postinstall runasoriginaluser

[UninstallRun]
Filename: "taskkill"; Parameters: "/f /im ControlPC.exe"; Flags: runhidden; RunOnceId: "cerrar"
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=""Control PC"""; Flags: runhidden; RunOnceId: "firewall"

; Instalador de Nebula Defender (Inno Setup 6).
; Compilar en Windows después de PyInstaller:
;   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" instalador.iss
#define Version "0.2.0"

[Setup]
AppId={{6F1C2B9E-4D7A-4E7B-9C1A-5B2D8E0F3A61}
AppName=Nebula Defender
AppVersion={#Version}
AppVerName=Nebula Defender {#Version}
AppPublisher=FORBIDDEN S.A.S.
AppPublisherURL=https://vestasecurity.date/aplicaciones/nebula-defender/
AppSupportURL=https://github.com/s-Nebula/nebula-defender/issues
AppUpdatesURL=https://github.com/s-Nebula/nebula-defender/releases
AppCopyright=Copyright (C) 2026 FORBIDDEN S.A.S.
DefaultDirName={autopf}\Nebula Defender
DefaultGroupName=Nebula Defender
DisableProgramGroupPage=yes
LicenseFile=LICENSE.txt
OutputDir=salida
OutputBaseFilename=Nebula-Defender-{#Version}-Instalador
SetupIconFile=nebula-defender.ico
UninstallDisplayIcon={app}\NebulaDefender.exe
UninstallDisplayName=Nebula Defender
VersionInfoVersion={#Version}
VersionInfoCompany=FORBIDDEN S.A.S.
VersionInfoDescription=Instalador de Nebula Defender
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "escritorio"; Description: "Crear un acceso directo en el Escritorio"; GroupDescription: "Accesos directos:"

[Files]
Source: "dist\NebulaDefender\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Nebula Defender"; Filename: "{app}\NebulaDefender.exe"; Comment: "Revisa la memoria de tu equipo"; AppUserModelID: "FORBIDDEN.NebulaDefender"
Name: "{group}\Desinstalar Nebula Defender"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Nebula Defender"; Filename: "{app}\NebulaDefender.exe"; Tasks: escritorio; Comment: "Revisa la memoria de tu equipo"

[Run]
Filename: "{app}\NebulaDefender.exe"; Description: "Abrir Nebula Defender"; Flags: nowait postinstall skipifsilent shellexec
; Actualización desde la propia app (/ACTUALIZAR=1, modo silencioso): la vuelve a abrir al terminar.
Filename: "{app}\NebulaDefender.exe"; Flags: nowait shellexec; Check: EsActualizacion

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\NebulaDefender\actualizaciones"
Type: filesandordirs; Name: "{app}\_internal\__pycache__"

[Code]
function EsActualizacion(): Boolean;
begin
  Result := ExpandConstant('{param:ACTUALIZAR|0}') = '1';
end;

{ La ventana usa Microsoft Edge WebView2, que trae Windows 11 y casi todos los Windows 10 al día. }
function WebView2Instalado(): Boolean;
var v: String;
begin
  Result :=
    RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', v) and (v <> '') and (v <> '0.0.0.0')
    or RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', v) and (v <> '') and (v <> '0.0.0.0');
end;

function InitializeSetup(): Boolean;
var codigo: Integer;
begin
  Result := True;
  if not WebView2Instalado() then
    if MsgBox('Nebula Defender necesita Microsoft Edge WebView2, un componente gratuito de Microsoft que falta en este equipo.' + #13#10#13#10 +
              '¿Quieres abrir la página de descarga? Instálalo y vuelve a ejecutar este instalador.', mbConfirmation, MB_YESNO) = IDYES then
    begin
      ShellExec('open', 'https://go.microsoft.com/fwlink/p/?LinkId=2124703', '', '', SW_SHOWNORMAL, ewNoWait, codigo);
      Result := False;
    end;
end;

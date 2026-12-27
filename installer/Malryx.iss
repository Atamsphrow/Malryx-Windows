; Installateur Malryx (Inno Setup 6) – compilé par build.ps1 :  ISCC.exe /DAppVersion=x.y.z installer\Malryx.iss
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6B1F3C2A-8E4D-4C1B-9F2E-4D6A7B8C9E10}
AppName=Malryx
AppVersion={#AppVersion}
AppVerName=Malryx {#AppVersion}
AppPublisher=Malryx
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\Malryx
DefaultGroupName=Malryx
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=Malryx-Setup
SetupIconFile=..\assets\malryx.ico
UninstallDisplayIcon={app}\Malryx.exe
Compression=lzma2/ultra64
SolidCompression=yes
; minimum de Qt 6 : Windows 10 version 1809. En dessous, Malryx s'installerait sans pouvoir démarrer.
MinVersion=10.0.17763
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Messages]
fr.WindowsVersionNotSupported=Malryx nécessite Windows 10 (version 1809 ou plus récente) ou Windows 11, en 64 bits.%n%nCe PC utilise une version de Windows plus ancienne : rien n'a été installé.

[Tasks]
Name: "desktopicon"; Description: "Créer une icône sur le Bureau"; Flags: unchecked
Name: "autostart"; Description: "Lancer Malryx au démarrage de Windows (recommandé)"
Name: "contextmenu"; Description: "Ajouter « Analyser avec Malryx » au clic droit"

[Files]
Source: "..\dist\Malryx\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Malryx"; Filename: "{app}\Malryx.exe"
Name: "{group}\Malryx – Diagnostic"; Filename: "{app}\Malryx.exe"; Parameters: "--diagnostic"; \
  Comment: "Crée un rapport de diagnostic sur le Bureau (à envoyer en cas de problème)"
Name: "{group}\Désinstaller Malryx"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Malryx"; Filename: "{app}\Malryx.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Malryx"; \
  ValueData: """{app}\Malryx.exe"" --minimized"; Tasks: autostart; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\*\shell\Malryx"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Analyser avec Malryx"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\*\shell\Malryx"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Malryx.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\Malryx\command"; ValueType: string; ValueData: """{app}\Malryx.exe"" --scan ""%1"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Malryx"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Analyser avec Malryx"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Malryx"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Malryx.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Malryx\command"; ValueType: string; ValueData: """{app}\Malryx.exe"" --scan ""%1"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Drive\shell\Malryx"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Analyser avec Malryx"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Drive\shell\Malryx"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Malryx.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Drive\shell\Malryx\command"; ValueType: string; ValueData: """{app}\Malryx.exe"" --scan ""%1"""; Tasks: contextmenu

[Run]
Filename: "{app}\Malryx.exe"; Description: "Lancer Malryx"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\_internal"

[Code]
// Désinstallation complète. Le gros du travail est fait par Malryx lui-même (malryx/uninstall.py), lancé AVANT la
// suppression du programme : données, fichiers-appâts, registre, fichier hosts, pilote, réglages Windows modifiés.
var
  RebootNeeded: Boolean;

function HasQuarantine: Boolean;
var
  F: TFindRec;
begin
  Result := FindFirst(ExpandConstant('{localappdata}\Malryx\quarantaine\*.qtn'), F);
  if Result then FindClose(F);
end;

function InitializeUninstall: Boolean;
begin
  Result := True;
  if HasQuarantine then
    Result := SuppressibleMsgBox('Des fichiers sont encore en quarantaine. La désinstallation les supprimera DÉFINITIVEMENT, ' +
      'avec les réglages et l''historique de Malryx.' + #13#10#13#10 + 'Pour en récupérer un, répondez Non, puis ouvrez ' +
      'Malryx → Historique → Quarantaine → Restaurer.' + #13#10#13#10 + 'Continuer ?',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDYES) = IDYES;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    if not Exec(ExpandConstant('{app}\Malryx.exe'), '--uninstall-cleanup --yes', '', SW_HIDE, ewWaitUntilTerminated, Code) then
      Code := -1;
    Log(Format('Nettoyage de Malryx : code %d', [Code]));
    RebootNeeded := Code = 2;
    // secours : Malryx resté ouvert verrouillerait ses propres fichiers
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM Malryx.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
  if CurUninstallStep = usPostUninstall then
  begin
    // secours si Malryx.exe n'a pas pu s'exécuter (fichier abîmé ou bloqué) : l'essentiel est supprimé quand même
    DelTree(ExpandConstant('{localappdata}\Malryx'), True, True, True);
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Malryx');
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\*\shell\Malryx');
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\Directory\shell\Malryx');
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\Drive\shell\Malryx');
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Malryx');
  end;
end;

function UninstallNeedRestart: Boolean;
begin
  Result := RebootNeeded;
end;

; UTAVO Windows x64 Inno Setup 6 Installer Script
; Complete per-user installer provisioning UTAVO Desktop, app-owned Python CLI (.venv),
; and Dogfood dependencies. Preserves historical AppId and user SQLite databases.

#ifndef AppVersion
  #define AppVersion "1.5.0"
#endif

#define AppName "UTAVO"
#define AppPublisher "Voidwalker-AT"
#define AppURL "https://github.com/Voidwalker-AT/UTAVO"
#define AppExeName "utavo-desktop.exe"

[Setup]
AppId={{B7F4E2D1-6C5A-4B8E-9D3F-1A2B3C4D5E6F}}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
DefaultDirName={autopf}\UTAVO
DefaultGroupName={#AppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\apps\utavo-desktop\src-tauri\icons\icon.ico
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName} {#AppVersion}
OutputDir=..\dist
OutputBaseFilename=UTAVO-v{#AppVersion}-windows-x64-setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
CloseApplications=yes
RestartApplications=no
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addtopath"; Description: "Add UTAVO CLI (utavo) to your user PATH"; GroupDescription: "Command-line integration:"; Flags: checkedonce
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\stage\utavo-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\stage\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\dist\stage\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\stage\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\stage\TERMS_OF_USE.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\dist\stage\PRIVACY_POLICY.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\dist\stage\TELEMETRY.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\dist\stage\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\installer\bootstrap_utavo_backend.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\stage\payload\utavo-{#AppVersion}-py3-none-any.whl"; DestDir: "{app}\payload"; Flags: ignoreversion
Source: "..\dist\stage\payload\wheel.sha256"; DestDir: "{app}\payload"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}\UTAVO Workbench"; Filename: "{app}\{#AppExeName}"; IconFilename: "{app}\{#AppExeName}"
Name: "{autoprograms}\{#AppName}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\UTAVO Workbench"; Filename: "{app}\{#AppExeName}"; IconFilename: "{app}\{#AppExeName}"; Tasks: desktopicon

[UninstallDelete]
Type: filesandordirs; Name: "{app}\.venv"
Type: filesandordirs; Name: "{app}\.venv_staging"
Type: filesandordirs; Name: "{app}\.venv_backup"
Type: filesandordirs; Name: "{app}\runtime"
Type: filesandordirs; Name: "{app}\payload"
Type: files; Name: "{app}\utavo.exe"
Type: files; Name: "{app}\utavo.cmd"
Type: files; Name: "{app}\install-backend.log"
Type: files; Name: "{app}\install-backend-status.json"

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,UTAVO Workbench}"; Flags: nowait postinstall skipifsilent

[Code]
var
  BackendProvisionFailed: Boolean;

function IsWebView2Installed(): Boolean;
var
  Ver: String;
begin
  Result := False;
  if RegQueryStringValue(HKLM64, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0') then
    Result := True
  else if RegQueryStringValue(HKLM32, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0') then
    Result := True
  else if RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0') then
    Result := True;
end;

function NormalizeDir(const S: String): String;
begin
  Result := Trim(S);
  while (Length(Result) > 1) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
  Result := Lowercase(Result);
end;

const
  InstallerStateKey = 'Software\\Voidwalker-AT\\UTAVO\\InstallerState';

procedure AddDirToUserPath(const DirToAdd: String);
var
  CurrentPath, Remaining, Entry, NormTarget, NewPath, PrevOwnedDir: String;
  P: Integer;
  PrevOwned: Cardinal;
  Found, AlreadyOwned, WriteOk: Boolean;
begin
  NormTarget := NormalizeDir(DirToAdd);
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', CurrentPath) then
    CurrentPath := '';

  AlreadyOwned := False;
  if RegQueryDWordValue(HKCU, InstallerStateKey, 'PathOwnedByInstaller', PrevOwned) and
     (PrevOwned = 1) and
     RegQueryStringValue(HKCU, InstallerStateKey, 'OwnedPathDir', PrevOwnedDir) and
     (NormalizeDir(PrevOwnedDir) = NormTarget) then
    AlreadyOwned := True;

  Found := False;
  Remaining := CurrentPath;
  NewPath := '';
  while Remaining <> '' do
  begin
    P := Pos(';', Remaining);
    if P > 0 then
    begin
      Entry := Copy(Remaining, 1, P - 1);
      Delete(Remaining, 1, P);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;
    if Trim(Entry) <> '' then
    begin
      if NormalizeDir(Entry) = NormTarget then
        Found := True;
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Trim(Entry);
    end;
  end;

  if not Found then
  begin
    if NewPath <> '' then
      NewPath := NewPath + ';';
    NewPath := NewPath + DirToAdd;
    WriteOk := RegWriteExpandStringValue(HKCU, 'Environment', 'Path', NewPath);
    if WriteOk then
    begin
      if (not RegWriteDWordValue(HKCU, InstallerStateKey, 'PathOwnedByInstaller', 1)) or
         (not RegWriteStringValue(HKCU, InstallerStateKey, 'OwnedPathDir', NormTarget)) then
      begin
        Log('ERROR: Failed to persist PATH ownership metadata for ' + NormTarget + '; rolling back HKCU\Environment\Path');
        if RegWriteExpandStringValue(HKCU, 'Environment', 'Path', CurrentPath) then
        begin
          RegWriteDWordValue(HKCU, InstallerStateKey, 'PathOwnedByInstaller', 0);
          RegWriteStringValue(HKCU, InstallerStateKey, 'OwnedPathDir', '');
          Log('PATH rolled back cleanly after ownership metadata persistence failure.');
        end
        else
        begin
          if SaveStringToFile(ExpandConstant('{app}\path_recovery_pending.txt'),
            'RECOVERY_REQUIRED: PATH mutated to add ' + DirToAdd + ' but ownership metadata and rollback both failed.' + #13#10, False) then
            Log('RECOVERY_REQUIRED: PATH rollback failed; wrote path_recovery_pending.txt')
          else
            Log('CRITICAL_RECOVERY_REQUIRED: PATH rollback failed AND failed to write path_recovery_pending.txt for ' + DirToAdd);
        end;
      end;
    end
    else
    begin
      Log('WARNING: Failed to update HKCU\Environment\Path for ' + DirToAdd);
      RegWriteDWordValue(HKCU, InstallerStateKey, 'PathOwnedByInstaller', 0);
    end;
  end
  else if AlreadyOwned then
  begin
    RegWriteDWordValue(HKCU, InstallerStateKey, 'PathOwnedByInstaller', 1);
    RegWriteStringValue(HKCU, InstallerStateKey, 'OwnedPathDir', NormTarget);
  end
  else
  begin
    // Pre-existing user or external channel PATH entry: preserve ownership as external
    RegWriteDWordValue(HKCU, InstallerStateKey, 'PathOwnedByInstaller', 0);
    RegWriteStringValue(HKCU, InstallerStateKey, 'OwnedPathDir', '');
  end;
end;

procedure RemoveDirFromUserPath(const DirToRemove: String);
var
  CurrentPath, Remaining, Entry, NormTarget, NewPath, OwnedDir: String;
  P: Integer;
  OwnedFlag: Cardinal;
begin
  NormTarget := NormalizeDir(DirToRemove);
  if (not RegQueryDWordValue(HKCU, InstallerStateKey, 'PathOwnedByInstaller', OwnedFlag)) or
     (OwnedFlag <> 1) or
     (not RegQueryStringValue(HKCU, InstallerStateKey, 'OwnedPathDir', OwnedDir)) or
     (NormalizeDir(OwnedDir) <> NormTarget) then
  begin
    Log('Skipping PATH removal for ' + DirToRemove + ' (entry not owned by installer).');
    RegDeleteKeyIncludingSubkeys(HKCU, InstallerStateKey);
    Exit;
  end;

  if not RegQueryStringValue(HKCU, 'Environment', 'Path', CurrentPath) then
  begin
    RegDeleteKeyIncludingSubkeys(HKCU, InstallerStateKey);
    Exit;
  end;

  Remaining := CurrentPath;
  NewPath := '';
  while Remaining <> '' do
  begin
    P := Pos(';', Remaining);
    if P > 0 then
    begin
      Entry := Copy(Remaining, 1, P - 1);
      Delete(Remaining, 1, P);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;
    if (Trim(Entry) <> '') and (NormalizeDir(Entry) <> NormTarget) then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Trim(Entry);
    end;
  end;

  if NewPath <> CurrentPath then
  begin
    if RegWriteExpandStringValue(HKCU, 'Environment', 'Path', NewPath) then
      RegDeleteKeyIncludingSubkeys(HKCU, InstallerStateKey)
    else
      Log('WARNING: Failed to remove owned PATH entry for ' + DirToRemove + '; preserving ownership metadata for recovery');
  end
  else
    RegDeleteKeyIncludingSubkeys(HKCU, InstallerStateKey);
end;

function InitializeSetup(): Boolean;
begin
  BackendProvisionFailed := False;
  Result := True;
  if (not WizardSilent()) and (not IsWebView2Installed()) then
  begin
    MsgBox(
      'Microsoft Edge WebView2 Runtime was not detected on this machine.' + #13#10 + #13#10 +
      'UTAVO CLI will work immediately, and UTAVO Workbench requires WebView2 Runtime.' + #13#10 +
      'You can install it anytime from https://developer.microsoft.com/microsoft-edge/webview2/',
      mbInformation, MB_OK
    );
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, ScriptPath, WheelPath, ShaPath, Params: String;
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := ExpandConstant('{app}');
    ScriptPath := AppDir + '\bootstrap_utavo_backend.ps1';
    WheelPath := AppDir + '\payload\utavo-{#AppVersion}-py3-none-any.whl';
    ShaPath := AppDir + '\payload\wheel.sha256';
    Params := '-NoProfile -ExecutionPolicy Bypass -File "' + ScriptPath + '"' +
              ' -InstallDir "' + AppDir + '"' +
              ' -WheelPath "' + WheelPath + '"' +
              ' -Sha256File "' + ShaPath + '"' +
              ' -ExpectedVersion "{#AppVersion}"';

    WizardForm.StatusLabel.Caption := 'Provisioning UTAVO Python CLI and Dogfood runtime...';
    if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Params, AppDir, SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    begin
      BackendProvisionFailed := True;
      Log('UTAVO backend provisioning failed with exit code ' + IntToStr(ResultCode));
      if not WizardSilent() then
      begin
        MsgBox(
          'UTAVO Desktop was installed, but Python CLI/Dogfood provisioning failed (exit code ' + IntToStr(ResultCode) + ').' + #13#10 + #13#10 +
          'See "' + AppDir + '\install-backend.log" for details. Your existing UTAVO database was not modified.',
          mbError, MB_OK
        );
      end;
      Exit;
    end;

    if WizardIsTaskSelected('addtopath') then
      AddDirToUserPath(AppDir);
  end;
end;

function GetCustomSetupExitCode(): Integer;
begin
  if BackendProvisionFailed then
    Result := 1603
  else
    Result := 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromUserPath(ExpandConstant('{app}'));
end;

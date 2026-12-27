<#
  Autotest de Malryx sur un vrai Windows (exécuté par le build GitHub après la compilation).
  1. dist\Malryx.exe --selftest --require-clamav   (exe portable)
  2. le même exe avec un profil utilisateur au nom accentué et non latin (« Тест Hélène ») :
     reproduit les PC dont le nom d'utilisateur empêchait ClamAV de démarrer
  3. installation silencieuse de dist\Malryx-Setup.exe, puis Malryx.exe --selftest (version installée)
  4. rapport de diagnostic de la version installée (ClamAV testé à part, sans l'interface)
  5. désinstallation silencieuse : aucune trace de Malryx ne doit rester (données, registre, fichiers-appâts, hosts)
  Échec du build si l'application plante, si une page ne s'affiche pas, si une fonction système lève une
  erreur, si la détection / la quarantaine chiffrée échoue, ou si ClamAV ne démarre pas, ne détecte pas le
  fichier de test EICAR, a une base embarquée abîmée ou une DLL qui n'est pas livrée avec lui.
  Les rapports sont dans autotest\ (publiés comme artefact « Autotest » du build).
#>
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root "autotest"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $out | Out-Null
$failed = @()

function Show-CrashLogs($appdata) {
    Get-ChildItem (Join-Path $appdata "Malryx\journaux") -Filter "plantage-*.txt" -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host "`n----- $($_.Name) -----" -ForegroundColor Red; Get-Content $_.FullName | Write-Host }
    $console = Join-Path $appdata "Malryx\journaux\malryx-console.log"
    if (Test-Path $console) { Write-Host "`n----- malryx-console.log (fin) -----"; Get-Content $console -Tail 40 | Write-Host }
}

function Stop-Clamd {
    # un clamd orphelin garderait ~1,2 Go de mémoire pour le test suivant
    Get-Process clamd -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

function Save-ClamLogs($clam, $name) {
    if (-not $clam -or -not $clam.dossier) { return }
    $dir = ($clam.dossier -split " \(")[0]
    $dest = Join-Path $out "clamav-$name"
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    foreach ($f in @("clamd.log", "clamd.log.1", "clamd-console.log", "clamd.conf", "freshclam.log")) {
        $src = Join-Path $dir $f
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $dest "$f.txt") -Force }
    }
}

function Invoke-Selftest($exe, $name, $appdata) {
    Write-Host "`n==> Autotest : $name ($exe)" -ForegroundColor Cyan
    if (-not $appdata) { $appdata = Join-Path $out "appdata-$name" }   # données isolées pour chaque test
    New-Item -ItemType Directory -Force -Path $appdata | Out-Null
    Write-Host "    LOCALAPPDATA = $appdata"
    $env:LOCALAPPDATA = $appdata
    $report = Join-Path $out "$name.json"
    Stop-Clamd
    $t0 = Get-Date
    $p = Start-Process -FilePath $exe -ArgumentList @("--selftest", "`"$report`"", "--seconds", "600", "--require-clamav") -PassThru
    $null = $p.Handle                                        # nécessaire pour lire ExitCode ensuite
    if (-not $p.WaitForExit(900000)) {
        try { $p.Kill() } catch {}
        Stop-Clamd
        Show-CrashLogs $appdata
        return "$name : l'application ne s'est pas terminée en 15 minutes"
    }
    $code = $p.ExitCode
    Stop-Clamd
    Write-Host ("Terminé en {0:N0} s, code de sortie {1}" -f ((Get-Date) - $t0).TotalSeconds, $code)
    if (-not (Test-Path $report)) {
        Show-CrashLogs $appdata
        return "$name : l'application s'est arrêtée brutalement (code $code), aucun rapport produit"
    }
    $r = Get-Content $report -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($s in $r.'étapes'.PSObject.Properties) {
        $ok = if ($null -eq $s.Value.ok) { $true } else { $s.Value.ok }
        Write-Host ("  {0,-28} {1}" -f $s.Name, $(if ($ok) { "OK" } else { "ÉCHEC" })) -ForegroundColor $(if ($ok) { "Green" } else { "Red" })
    }
    $clam = $r.'étapes'.ClamAV.result
    if ($clam) {
        Write-Host "  --- ClamAV ---"
        foreach ($k in @("état", "moteur", "dossier", "dépendances", "mémoire", "chargement", "attente", "test EICAR (en mémoire)", "erreur", "corrections")) {
            if ($null -ne $clam.$k) { Write-Host ("  {0,-24} {1}" -f $k, ($clam.$k -join " | ")) }
        }
        if ($clam.bases -is [System.Management.Automation.PSCustomObject]) { $clam.bases.PSObject.Properties | ForEach-Object { Write-Host ("  base {0,-19} {1}" -f $_.Name, $_.Value) } }
        elseif ($clam.bases) { Write-Host "  bases                    $($clam.bases)" }
        if (-not $r.'étapes'.ClamAV.ok -and $clam.journal) { Write-Host "  journal de clamd :"; $clam.journal | ForEach-Object { Write-Host "    $_" } }
        Save-ClamLogs $clam $name
    }
    $emb = $r.'étapes'.'bases ClamAV embarquées'.result
    if ($emb -is [System.Management.Automation.PSCustomObject]) { $emb.PSObject.Properties | ForEach-Object { Write-Host ("  embarquée {0,-14} {1}" -f $_.Name, $_.Value) } }
    if (-not $r.ok) {
        Write-Host "  Problèmes :" -ForegroundColor Red
        $r.'problèmes' | ForEach-Object { Write-Host "   - $_" -ForegroundColor Red }
        Show-CrashLogs $appdata
        return "$name : $($r.'problèmes'.Count) problème(s)"
    }
    if ($code -ne 0) { Write-Host "::warning::$name : tout a été vérifié, mais l'application s'est terminée par une erreur (code $code)" }
    return $null
}

# 1. exe portable
if (Test-Path "$root\dist\Malryx.exe") {
    $f = Invoke-Selftest "$root\dist\Malryx.exe" "portable"
    if ($f) { $failed += $f }

    # 2. même exe, nom d'utilisateur accentué + alphabet non latin (chemins non ASCII)
    $f = Invoke-Selftest "$root\dist\Malryx.exe" "non-ascii" (Join-Path $out "appdata-non-ascii\Тест Hélène\AppData\Local")
    if ($f) { $failed += $f }
}

# 3. installateur (installation silencieuse, sans raccourcis ni démarrage automatique)
if (Test-Path "$root\dist\Malryx-Setup.exe") {
    $inst = Join-Path $out "installation"
    Write-Host "`n==> Installation silencieuse dans $inst" -ForegroundColor Cyan
    $p = Start-Process "$root\dist\Malryx-Setup.exe" -ArgumentList @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-",
        "/NOICONS", "/TASKS=`"`"", "/DIR=`"$inst`"", "/LOG=`"$out\installation.log`"") -PassThru -Wait
    if ($p.ExitCode -ne 0 -or -not (Test-Path "$inst\Malryx.exe")) {
        $failed += "installateur : échec (code $($p.ExitCode), voir installation.log)"
    } else {
        $f = Invoke-Selftest "$inst\Malryx.exe" "installé"
        if ($f) { $failed += $f }
        # 4. rapport de diagnostic lisible (artefact) : ClamAV y est testé une seconde fois, sans l'interface
        $env:LOCALAPPDATA = Join-Path $out "appdata-installé"
        Write-Host "`n==> Rapport de diagnostic" -ForegroundColor Cyan
        $p = Start-Process "$inst\Malryx.exe" -ArgumentList @("--diagnostic", "`"$out\diagnostic.txt`"", "--no-open") -PassThru
        $null = $p.Handle
        if (-not $p.WaitForExit(900000)) { try { $p.Kill() } catch {} ; Write-Warning "diagnostic : délai dépassé" }
        Stop-Clamd
        if (Test-Path "$out\diagnostic.txt") {
            $txt = Get-Content "$out\diagnostic.txt" -Encoding UTF8
            $i = 0..($txt.Count - 1) | Where-Object { $txt[$_] -like "== ClamAV ==*" } | Select-Object -First 1
            if ($null -ne $i) { $txt[$i..([Math]::Min($i + 16, $txt.Count - 1))] | ForEach-Object { Write-Host $_ } }
        }

        # 5. désinstallation : on ajoute les traces que laisse un usage normal, puis on vérifie qu'il ne reste rien
        Write-Host "`n==> Désinstallation" -ForegroundColor Cyan
        $data = Join-Path $env:LOCALAPPDATA "Malryx"
        $docs = Join-Path $env:USERPROFILE "Documents"
        New-Item -ItemType Directory -Force -Path $docs, "$data\quarantaine", "$env:ProgramData\Malryx\u0123456789" | Out-Null
        $canary = Join-Path $docs "!_Malryx_Factures_2024.docx"
        Set-Content -LiteralPath $canary -Value "appât"
        (Get-Item -LiteralPath $canary -Force).Attributes = "Hidden, System"
        Set-Content "$data\quarantaine\test.qtn" "x"
        $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
        $before = (Get-Content $hosts -Raw).TrimEnd()
        Add-Content $hosts "`r`n# >>> Malryx Protection Web >>>`r`n0.0.0.0 exemple-malveillant.test`r`n# <<< Malryx Protection Web <<<"
        $run = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
        if (-not (Test-Path $run)) { New-Item $run -Force | Out-Null }
        Set-ItemProperty $run "Malryx" "`"$inst\Malryx.exe`" --minimized"
        New-Item "HKCU:\Software\Classes\Drive\shell\Malryx\command" -Force | Out-Null
        New-Item "HKCU:\Software\Malryx\DisabledAutoruns\HKCU" -Force | Out-Null
        Set-ItemProperty "HKCU:\Software\Malryx\DisabledAutoruns\HKCU" "MalryxTestAppli" "C:\Windows\notepad.exe"

        $p = Start-Process "$inst\unins000.exe" -ArgumentList @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
            "/LOG=`"$out\desinstallation.log`"") -PassThru -Wait
        # le désinstallateur continue depuis une copie temporaire : on attend la fin réelle
        for ($i = 0; $i -lt 60 -and (Test-Path "$inst\unins000.exe"); $i++) { Start-Sleep 1 }
        $left = @($inst, $data, $canary, "$env:ProgramData\Malryx", "HKCU:\Software\Malryx",
                  "HKCU:\Software\Classes\Drive\shell\Malryx") | Where-Object { Test-Path -LiteralPath $_ }
        if ((Get-ItemProperty $run).Malryx) { $left += "Run\Malryx" }
        if ((Get-Content $hosts -Raw).TrimEnd() -ne $before) { $left += "fichier hosts" }
        if ((Get-ItemProperty $run).MalryxTestAppli -ne "C:\Windows\notepad.exe") { $left += "élément de démarrage de l'utilisateur perdu" }
        Remove-ItemProperty $run "MalryxTestAppli" -ErrorAction SilentlyContinue
        if ($left) { $failed += "désinstallation incomplète : $($left -join ', ')" } else { Write-Host "Aucune trace restante." -ForegroundColor Green }
    }
}

# Windows Defender a-t-il signalé quelque chose pendant les tests ? (faux positifs)
try {
    $det = Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddHours(-2) }
    if ($det) {
        Write-Warning "Windows Defender a signalé :"
        $det | ForEach-Object { Write-Warning ("  {0} → {1}" -f $_.ThreatID, ($_.Resources -join ", ")) }
    } else { Write-Host "`nWindows Defender : aucune détection pendant les tests." }
} catch { Write-Host "Windows Defender : état indisponible sur cette machine." }

if ($failed) {
    Write-Host "`nAUTOTEST EN ÉCHEC :" -ForegroundColor Red
    $failed | ForEach-Object { Write-Host " - $_" -ForegroundColor Red }
    exit 1
}
Write-Host "`nAUTOTEST RÉUSSI : l'exe portable (profil normal et profil accentué) et la version installée démarrent, et ClamAV détecte le fichier de test EICAR." -ForegroundColor Green

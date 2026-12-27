"""Liste autorisée : « Ignorer toujours » doit vraiment tout ignorer, et seulement ce qui a été autorisé."""
import os

from conftest import run_worker
from malryx.engine import MALWARE

BAD = b"powershell -enc " + b"A" * 80 + b"; vssadmin delete shadows /all ; Set-MpPreference -DisableRealtimeMonitoring $true"


def test_fichier_autorise_non_signale(engine, settings, tmp_path, qapp):
    from malryx.gui.workers import ScanWorker
    f = tmp_path / "outil.ps1"; f.write_bytes(BAD)
    g = tmp_path / "autre.ps1"; g.write_bytes(BAD + b" # autre")
    settings["exclusions"] = [str(f)]
    got = run_worker(qapp, ScanWorker(engine, settings, "personnalisée", [str(tmp_path)]))
    assert [r["path"] for r in got["found"]] == [str(g)]
    got = run_worker(qapp, ScanWorker(engine, settings, "personnalisée", [str(f)]))      # analysé directement
    assert got["found"] == []


def test_dossier_voisin_non_autorise(engine, settings, tmp_path):
    """Autoriser …/App n'autorise pas …/AppData ni …/App2.exe."""
    settings["exclusions"] = [str(tmp_path / "App")]
    assert engine.is_excluded(tmp_path / "App")
    assert engine.is_excluded(tmp_path / "App" / "sous" / "x.exe")
    assert not engine.is_excluded(tmp_path / "AppData" / "x.exe")
    assert not engine.is_excluded(str(tmp_path / "App") + "2.exe")


def test_barre_oblique_finale(engine, settings, tmp_path):
    settings["exclusions"] = [str(tmp_path) + os.sep, tmp_path.as_posix() + "/b/"]
    assert engine.is_excluded(tmp_path / "a.exe") and engine.is_excluded(tmp_path)
    assert not engine.is_excluded(tmp_path.parent)


def test_detournement_du_registre_autorise(engine, settings, qapp, monkeypatch):
    """Un réglage du registre autorisé revenait à chaque analyse (Shell remplacé volontairement, par exemple)."""
    from malryx import winsys
    from malryx.gui.workers import ScanWorker
    f = {"hive": "HKLM", "key": r"SOFTWARE\X\Winlogon", "value": "Shell", "data": "cairo.exe", "fix": "explorer.exe", "reason": "Shell modifié"}
    monkeypatch.setattr(winsys, "registry_findings", lambda: [dict(f)])
    monkeypatch.setattr(winsys, "running_executables", dict)
    monkeypatch.setattr(winsys, "all_startup_items", lambda *a, **k: [])
    monkeypatch.setattr(winsys, "risky_dirs", list)
    r = run_worker(qapp, ScanWorker(engine, settings, "rapide"))
    assert [x["verdict"] for x in r["found"]] == [MALWARE]
    settings["exclusions"] = [r["found"][0]["path"]]
    assert run_worker(qapp, ScanWorker(engine, settings, "rapide"))["found"] == []

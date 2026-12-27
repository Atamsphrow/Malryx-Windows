"""Analyses : un fichier abîmé, une panne ou une annulation ne doivent ni bloquer l'écran ni donner un faux « tout va bien »."""
import os
import struct
import time
import zipfile

import pytest

from conftest import run_worker


def broken_jar(p, how):
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("classes.dex", b"dex\n035\0" + os.urandom(5000))
    raw = bytearray(p.read_bytes())
    i = raw.index(b"PK\x03\x04"); n, m = struct.unpack_from("<HH", raw, i + 26); d = i + 30 + n + m
    if how == "zlib":
        raw[d:d + 40] = b"\xff" * 40                     # flux compressé illisible → zlib.error
    elif how == "eof":
        j = raw.index(b"PK\x01\x02"); struct.pack_into("<L", raw, j + 20, 9_000_000)   # taille compressée fausse → EOFError
    p.write_bytes(raw)
    return p


def test_petit_fichier_petite_memoire(engine, tmp_path):
    """200 Mo de mémoire étaient réservés pour lire le moindre fichier : 30 fois plus lent sous Windows."""
    import tracemalloc
    f = tmp_path / "a.bat"; f.write_text("echo bonjour")
    engine.scan_file(str(f), fresh=True)
    tracemalloc.start()
    try:
        engine.scan_file(str(f), fresh=True)
        assert tracemalloc.get_traced_memory()[1] < 5_000_000
    finally:
        tracemalloc.stop()


def test_script_piege_ne_bloque_pas(engine, tmp_path):
    """« certutil » répété 50 000 fois sur une ligne : chaque recherche relisait toute la ligne (vingt secondes de blocage)."""
    for word in ("certutil ", "bcdedit ", "set-mppreference ", "reg add ", "reg add" + " " * 3000, "-e ", "\\run recoveryenabled "):
        f = tmp_path / "piege.bat"; f.write_text((word * (524288 // len(word) + 1))[:524288])
        t = time.perf_counter()
        assert engine.scan_file(str(f), fresh=True)["verdict"] == "OK"
        assert time.perf_counter() - t < 3, word


def test_regles_des_scripts(engine):
    from malryx.engine import SCRIPT_RULES
    seen = {
        "commande PowerShell encodée": "powershell -enc " + "a" * 60,
        "téléchargement de code": "certutil -f -split -urlcache http://x/a.exe",
        "exécution dynamique (IEX)": "$x | iex",
        "fenêtre cachée": "powershell -w  hidden",
        "suppression des sauvegardes (ransomware)": "bcdedit /set {default} recoveryenabled no",
        "désactivation de Windows Defender": "set-mppreference -force -disablerealtimemonitoring $true",
        "accès au shell Windows": 'createobject("wscript.shell")',
        "création de persistance": "reg  add  hkcu\\software\\microsoft\\windows\\currentversion\\run /v x",
    }
    for label, text in seen.items():
        assert [r[2] for r in SCRIPT_RULES if any(h in text for h in r[0]) and r[1].search(text)] == [label]
    for text in ("reg add hkcu\\software\\x /v run", "certutil -hashfile a.txt", "bcdedit /enum", "iexplore.exe", "vssadmin list shadows"):
        assert not [r[2] for r in SCRIPT_RULES if any(h in text for h in r[0]) and r[1].search(text)], text


def test_entropie_sur_un_echantillon():
    """Un en-tête suivi d'un contenu chiffré, comme un programme compacté : même résultat qu'en comptant tout."""
    from malryx.engine import _sample, entropy
    for data in (os.urandom(900_000), b"\0" * 300_000 + os.urandom(700_000), os.urandom(70_000), b"abcd" * 100_000, b"x"):
        assert abs(entropy(_sample(data)) - entropy(data)) < 0.03 and len(_sample(data)) <= 131072


@pytest.mark.skipif(os.name != "nt", reason="Windows")
def test_clamav_discret_pendant_une_analyse():
    import subprocess

    import psutil

    from malryx.clamav import ClamAV
    c = ClamAV(log=lambda m: None)
    c.discreet(True)                    # ClamAV arrêté : sans effet
    c.proc = subprocess.Popen(["ping", "-n", "30", "127.0.0.1"], stdout=subprocess.DEVNULL)
    try:
        p = psutil.Process(c.proc.pid)
        c.discreet(True); assert p.nice() == psutil.BELOW_NORMAL_PRIORITY_CLASS
        c.discreet(False); assert p.nice() == psutil.NORMAL_PRIORITY_CLASS
    finally:
        c.proc.kill(); c.proc.wait()
    c.discreet(False)                   # ClamAV vient de s'arrêter


def test_archives_abimees(engine, tmp_path):
    for how in ("zlib", "eof"):
        r = engine.scan_file(broken_jar(tmp_path / f"{how}.jar", how))
        assert r["verdict"] in ("OK", "SUSPECT")


def test_une_erreur_n_arrete_pas_l_analyse(engine, settings, tmp_path, qapp, monkeypatch):
    """Un seul fichier qui fait échouer le moteur : l'écran restait bloqué sur « Analyse en cours… »."""
    from malryx.gui.workers import ScanWorker
    for i in range(30):
        (tmp_path / f"f{i}.txt").write_text(f"bonjour {i}")
    real = engine.scan_file
    monkeypatch.setattr(engine, "scan_file", lambda p, *a, **k: 1 / 0 if str(p).endswith("f7.txt") else real(p, *a, **k))
    got = run_worker(qapp, ScanWorker(engine, settings, "personnalisée", [str(tmp_path)]))
    assert len(got["done"]) == 1
    s = got["done"][0]
    assert s["count"] == 30 and not s["cancelled"]


def test_une_etape_en_panne_n_arrete_pas_l_analyse(engine, settings, tmp_path, qapp, monkeypatch):
    from malryx import winsys
    from malryx.gui.workers import ScanWorker
    (tmp_path / "a.bat").write_text("echo bonjour")
    monkeypatch.setattr(winsys, "running_executables", lambda: 1 / 0)
    monkeypatch.setattr(winsys, "all_startup_items", lambda *a, **k: [])
    monkeypatch.setattr(winsys, "risky_dirs", lambda: [tmp_path])
    got = run_worker(qapp, ScanWorker(engine, settings, "rapide"))
    assert len(got["done"]) == 1 and got["done"][0]["count"] == 1
    assert got["done"][0].get("errors")                  # et l'utilisateur doit en être informé


class FakeApp:
    def __init__(self, engine, settings):
        self.engine, self.settings = engine, settings
        self.sleep_mgr = None


def test_analyse_du_pc_annulee(engine, settings, monkeypatch):
    """« Arrêter » affichait « Aucun problème détecté – Votre PC est sain, rapide et protégé »."""
    from malryx import pcscan, winsys
    monkeypatch.setattr(winsys, "running_executables", lambda: {"/bin/sh": [1]})
    before = dict(settings["pcscan"])
    assert pcscan.run(FakeApp(engine, settings), cancel=lambda: True) is None
    assert settings["pcscan"] == before

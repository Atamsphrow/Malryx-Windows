"""Mémoire des fichiers sains (analyse rapide) et réglages."""
import json
import os
import time
from datetime import datetime, timedelta

import pytest

from malryx import appupdate, known, netfetch, winsys
from malryx.engine import Engine
from malryx.paths import data_dir
from malryx.settings import Settings
from malryx.winsys import stamp


@pytest.fixture(autouse=True)
def forget():
    known.forget()
    yield
    known.forget()


def old(path, content=b"MZ" + b"\0" * 400, wait=0.06):
    path.write_bytes(content)
    os.utime(path, (1e9, 1e9))
    time.sleep(wait)                # un fichier changé à l'instant n'est jamais retenu
    return path


def test_la_moindre_difference_fait_relire(tmp_path):
    k = known.KnownFiles("ab" * 32)
    f = old(tmp_path / "a.exe")
    k.add(str(f), stamp(f)); k.save(True)
    fresh = lambda fp="ab" * 32: known.KnownFiles(fp)                          # noqa: E731
    assert fresh().has(str(f), stamp(f)) and known.count() == 1
    assert not fresh("cd" * 32).has(str(f), stamp(f))                         # nouvelles signatures
    assert not fresh().has(str(f) + "x", stamp(f))                            # autre chemin
    old(f, b"MZ" + b"\1" * 400)                                               # modifié, puis ancienne date remise
    assert not fresh().has(str(f), stamp(f))
    raw = bytearray(data_dir(known.FILES).read_bytes()); raw[-1] ^= 1
    data_dir(known.FILES).write_bytes(raw)
    assert fresh().old == {}                                                  # fichier abîmé : on repart de zéro


def test_deux_changements_dans_le_meme_instant(tmp_path):
    """L'horloge de Windows avance par pas de 16 ms : un fichier modifié juste après son contrôle passait pour inchangé."""
    k = known.KnownFiles("ab" * 32)
    for i in range(30):
        f = old(tmp_path / f"{i}.exe", wait=0)
        k.add(f, stamp(f))
        old(f, b"MZ" + b"\1" * 400, wait=0)
        assert not k.has(f, stamp(f))
        time.sleep(0.06 * (i == 29))
        assert not k.has(f, stamp(f))


def test_fichiers_disparus_oublies_seulement_si_l_analyse_est_complete(tmp_path):
    a, b = old(tmp_path / "a"), old(tmp_path / "b")
    k = known.KnownFiles("00" * 32); k.add(a, stamp(a)); k.add(b, stamp(b)); k.save(True)
    k = known.KnownFiles("00" * 32); k.has(a, stamp(a)); k.save(False)
    assert known.count() == 2
    k = known.KnownFiles("00" * 32); k.has(a, stamp(a)); k.save(True)
    assert known.count() == 1


@pytest.fixture
def quick(qapp, engine, settings, tmp_path, monkeypatch):
    """quick() : analyse rapide d'un seul dossier ; renvoie les noms des fichiers réellement relus et le résumé."""
    from conftest import run_worker
    from malryx.gui import workers
    folder = tmp_path / "Téléchargements"; folder.mkdir()
    for i in range(20):
        old(folder / f"prog{i}.exe", b"MZ" + bytes([i]) * 5000, wait=0)
    monkeypatch.setattr(winsys, "risky_dirs", lambda: [folder])
    for name, value in (("running_executables", {}), ("all_startup_items", []), ("registry_findings", [])):
        monkeypatch.setattr(winsys, name, lambda v=value: v)
    read, real = [], engine._scan_file
    monkeypatch.setattr(engine, "_scan_file", lambda p, *a: (read.append(os.path.basename(p)), real(p, *a))[1])
    assert engine.rules_ready.wait(60)

    def run(mode="rapide", paths=()):
        read.clear()
        time.sleep(0.06)
        got = run_worker(qapp, workers.ScanWorker(engine, settings, mode, paths))
        return sorted(read), got["done"][0]
    run.folder = folder
    return run


def test_deuxieme_analyse_rapide(quick, settings, engine):
    """La question posée par l'utilisateur : « à chaque analyse, Malryx réanalyse chaque fichier ? »"""
    read, done = quick()
    assert len(read) == 20 and done["known"] == 0
    read, done = quick()
    assert read == [] and done["known"] == 20 and done["count"] == 20
    old(quick.folder / "prog3.exe", b"MZ modifie" * 50)
    (quick.folder / "nouveau.exe").write_bytes(b"MZ" * 99)
    assert quick()[0] == ["nouveau.exe", "prog3.exe"]
    assert len(quick("personnalisée", [str(quick.folder)])[0]) == 21       # l'utilisateur la demande exprès : tout est relu
    settings["remember_clean"] = False
    assert len(quick()[0]) == 21


def test_nouvelles_signatures_font_tout_relire(quick, engine):
    quick()
    data_dir("mes_hashes.txt").write_text("# rien\n")
    from malryx.engine import user_hashes_file
    before = user_hashes_file().read_bytes() if user_hashes_file().exists() else None
    user_hashes_file().write_text("a" * 64 + " Essai\n")
    try:
        engine.reload()
        assert engine.rules_ready.wait(60)
        assert len(quick()[0]) == 20
    finally:
        user_hashes_file().unlink() if before is None else user_hashes_file().write_bytes(before)
        data_dir("mes_hashes.txt").unlink(missing_ok=True)


def test_un_fichier_a_risque_n_est_jamais_retenu(quick):
    eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    old(quick.folder / "essai.com", eicar.encode())
    for _ in range(2):
        read, done = quick()
        assert "essai.com" in read and done["malware"] == 1


def test_programme_lance_deja_verifie(settings, tmp_path):
    """Chaque programme était retenu à sa première ouverture après chaque démarrage de l'ordinateur."""
    f = old(tmp_path / "outil.exe")
    a = Engine(settings, None)
    assert a.rules_ready.wait(60)
    assert not a.scan_file(str(f)).get("known")
    a.save_known(); a.hashdb.close()
    b = Engine(settings, None)
    assert b.rules_ready.wait(60)
    assert b.scan_file(str(f)).get("known") and not b.scan_file(str(f), fresh=True).get("known")
    b.hashdb.close()


# ---------------------------------------------------------------- réglages
def test_reglages_abimes(settings):
    p = data_dir("settings.json")
    for text in ("", "{", "[]", "null", '{"exclusions": 5, "schedule": [], "stats": {"scanned": "x"}, "sensitivity": null}',
                 '{"schedule": {"day": "lundi", "time": 12}}'):
        p.write_text(text, encoding="utf-8")
        s = Settings()
        assert s["exclusions"] == [] and s["schedule"]["day"] == 6 and s["stats"]["scanned"] == 0 and s.threshold == 40
        s.save()
        assert json.loads(p.read_text(encoding="utf-8"))["exclusions"] == []


def test_deux_reglages_ne_partagent_rien(settings):
    data_dir("settings.json").unlink(missing_ok=True)
    a = Settings(); a.data["exclusions"].append("x"); a.data["stats"]["scanned"] = 9
    assert Settings()["exclusions"] == [] and Settings()["stats"]["scanned"] == 0


# ---------------------------------------------------------------- nouvelle version
@pytest.fixture
def releases(monkeypatch):
    out = []
    monkeypatch.setattr(netfetch, "fetch_json", lambda url, **k: [{"tag_name": t} if isinstance(t, str) else t for t in out])
    return out


def test_nouvelle_version(settings, releases, monkeypatch):
    monkeypatch.setattr(appupdate, "VERSION", "3.0.9")
    settings.data["offline"] = False
    assert appupdate.due(settings)
    releases[:] = ["signatures", "v3.0.9", "v3.0.10", {"tag_name": "v4.0.0", "prerelease": True}, {"tag_name": None}, "v3.0.2"]
    assert appupdate.check(settings) == "3.0.10" and not appupdate.due(settings)          # 10 > 9, pas « 3.0.10 » < « 3.0.9 »
    monkeypatch.setattr(appupdate, "VERSION", "3.0.10")
    assert appupdate.newer(settings) is None
    settings["app_update"] = {**settings["app_update"], "last": (datetime.now() + timedelta(days=400)).isoformat()}
    assert appupdate.due(settings)                                                      # horloge du PC revenue en arrière
    settings.data["offline"] = True
    assert not appupdate.due(settings)

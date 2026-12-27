"""Quarantaine, menaces à traiter, historique : rien ne doit être perdu, oublié, ni remis au mauvais endroit."""
import json
import os
import shutil

import pytest

from malryx import elevate, history, quarantine, treat
from malryx.engine import MALWARE
from malryx.history import OpenThreats
from malryx.paths import data_dir

BODY = b"contenu malveillant " * 5000


def threat(path, **k):
    return {"path": str(path), "verdict": MALWARE, "threat": "Essai", "reasons": ["essai"], "sha256": None, "score": 100, **k}


@pytest.fixture(autouse=True)
def empty(monkeypatch):
    for f in quarantine.QDIR.iterdir():
        f.unlink()
    for n in ("menaces.json", "quarantaine.key"):
        data_dir(n).unlink(missing_ok=True)
    monkeypatch.setattr(quarantine, "_KEY", None)
    history.clear()


@pytest.fixture
def virus(tmp_path):
    f = tmp_path / "virus.exe"
    f.write_bytes(BODY)
    return f


def only():
    items = quarantine.list_items()
    assert len(items) == 1
    return items[0]


# ---------------------------------------------------------------- quarantaine
def test_aller_retour(virus, settings):
    quarantine.quarantine(virus, threat(virus))
    assert not virus.exists() and BODY[:40] not in (quarantine.QDIR / f"{only()['sha256']}.qtn").read_bytes()
    assert quarantine.restore(only()["sha256"], settings) == virus
    assert virus.read_bytes() == BODY and settings.is_excluded(virus) and quarantine.list_items() == []


@pytest.mark.parametrize("size", [0, 1, quarantine.CHUNK - 1, quarantine.CHUNK, quarantine.CHUNK + 1, 2 * quarantine.CHUNK])
def test_toutes_les_tailles(tmp_path, size):
    f = tmp_path / "x.bin"
    data = os.urandom(size)
    f.write_bytes(data)
    quarantine.quarantine(f, threat(f))
    quarantine.restore(only()["sha256"])
    assert f.read_bytes() == data


def test_deux_copies_identiques_remises_toutes_les_deux(tmp_path, settings):
    """Un seul élément en quarantaine pour deux copies : la restauration n'en remettait qu'une."""
    a, b = tmp_path / "Bureau" / "outil.exe", tmp_path / "Documents" / "outil.exe"
    for f in (a, b):
        f.parent.mkdir(); f.write_bytes(BODY); quarantine.quarantine(f, threat(f))
    assert only()["others"] == [str(a)]
    quarantine.restore(only()["sha256"], settings)
    assert a.read_bytes() == b.read_bytes() == BODY and settings.is_excluded(a) and settings.is_excluded(b)


def test_autorise_avant_d_etre_ecrit(virus, settings):
    """Sinon la protection en temps réel remet le fichier en quarantaine à l'instant où il réapparaît."""
    quarantine.quarantine(virus, threat(virus))
    order, real = [], quarantine._decrypt_file

    def watched(src, dst, sha):
        order.append(settings.is_excluded(dst)); real(src, dst, sha)
    quarantine._decrypt_file, sha = watched, only()["sha256"]
    try:
        quarantine.restore(sha, settings)
    finally:
        quarantine._decrypt_file = real
    assert order == [True]


def test_restauration_impossible_ne_laisse_pas_d_autorisation(virus, settings):
    quarantine.quarantine(virus, threat(virus))
    item = quarantine.QDIR / f"{only()['sha256']}.qtn"
    raw = bytearray(item.read_bytes()); raw[200] ^= 1; item.write_bytes(raw)
    res = quarantine.restore_many([only()["sha256"]], settings=settings)
    assert res[0][1] is None and "corrompu" in res[0][2]
    assert not virus.exists() and settings["exclusions"] == [] and len(quarantine.list_items()) == 1


def test_n_ecrase_jamais_un_fichier(virus, settings):
    quarantine.quarantine(virus, threat(virus))
    virus.write_bytes(b"nouvelle version")
    back = quarantine.restore(only()["sha256"], settings)
    assert virus.read_bytes() == b"nouvelle version" and back.name == "virus_restauré.exe" and back.read_bytes() == BODY


def test_dossier_choisi(virus, tmp_path, settings):
    """Clé USB absente ou dossier supprimé : l'utilisateur choisit où remettre le fichier."""
    quarantine.quarantine(virus, threat(virus))
    other = tmp_path / "ailleurs"; other.mkdir()
    assert quarantine.restore(only()["sha256"], settings, folder=other) == other / "virus.exe"


def test_cle_illisible_n_empeche_pas_d_isoler(virus, tmp_path, monkeypatch):
    """Mot de passe Windows réinitialisé : la clé ne se lit plus, et plus aucun virus ne pouvait être isolé."""
    quarantine.quarantine(virus, threat(virus))
    monkeypatch.setattr(quarantine, "_KEY", None)
    data_dir("quarantaine.key").write_bytes(b"abimee")
    with pytest.raises(OSError, match="illisible"):
        quarantine.restore(only()["sha256"])
    b = tmp_path / "b.exe"; b.write_bytes(b"autre " * 100)
    quarantine.quarantine(b, threat(b))
    assert not b.exists()
    new = next(i for i in quarantine.list_items() if i["original"] == str(b))
    assert quarantine.restore(new["sha256"]) == b and list(data_dir().glob("quarantaine.key.illisible-*"))


def test_fiche_abimee(virus):
    quarantine.quarantine(virus, threat(virus))
    sha = only()["sha256"]
    (quarantine.QDIR / f"{sha}.json").write_text("{coupé")
    assert quarantine.list_items() == [] and "abîmée" in quarantine.restore_many([sha])[0][2]


def test_ancien_format(tmp_path):
    f = tmp_path / "vieux.exe"
    sha = "ab" * 32
    (quarantine.QDIR / f"{sha}.qtn").write_bytes(bytes(x ^ 0x5A for x in b"MZ ancien"))
    (quarantine.QDIR / f"{sha}.json").write_text(json.dumps({"original": str(f), "sha256": sha, "threat": "x", "date": "2025-01-01T00:00:00"}))
    assert quarantine.restore(sha) == f and f.read_bytes() == b"MZ ancien"


# ---------------------------------------------------------------- traitement
def test_traiter_un_lot(tmp_path, monkeypatch):
    monkeypatch.setattr(elevate, "available", lambda: False)
    a, absent = tmp_path / "a.exe", tmp_path / "absent.exe"
    a.write_bytes(BODY)
    vital = threat(r"C:\Windows\System32\ntdll.dll" if os.name == "nt" else "/usr/bin/env")
    res = treat.neutralize([threat(a), threat(absent), vital])
    assert [r[1] for r in res] == ["mis en quarantaine", treat.ABSENT, None] and "protégé" in res[2][2]
    assert os.path.exists(vital["path"])


# ---------------------------------------------------------------- menaces à traiter
def test_menaces_gardees_apres_un_redemarrage(virus, settings):
    """Fermer Malryx sans avoir traité une menace la faisait disparaître du tableau de bord."""
    OpenThreats(settings).add([threat(virus)])
    again = OpenThreats(settings)
    assert [r["path"] for r in again.list()] == [str(virus)]
    again.close(again.list(), treated=True)
    assert len(OpenThreats(settings)) == 0 and settings["stats"]["threats"] == 1


def test_menace_autorisee_ou_supprimee_oubliee(virus, tmp_path, settings):
    b = tmp_path / "b.exe"; b.write_bytes(b"x")
    o = OpenThreats(settings); o.add([threat(virus), threat(b)])
    settings.allow([virus]); o.refresh()
    assert [r["path"] for r in o.list()] == [str(b)]
    b.unlink(); o.refresh()
    assert len(o) == 0


@pytest.mark.skipif(os.name == "nt", reason="droits Unix")
def test_cle_usb_debranchee_n_efface_pas_la_menace(tmp_path, settings, monkeypatch):
    f = tmp_path / "v.exe"; f.write_bytes(b"x")
    o = OpenThreats(settings); o.add([threat(f)])

    def unplugged(path):
        raise OSError(21, "le périphérique n'est pas prêt")
    monkeypatch.setattr(os, "lstat", unplugged)
    o.refresh()
    assert len(o) == 1


def test_reanalyse_saine_et_registre(virus, settings):
    reg = threat("HKCU\\Run\\x", registry={"hive": "HKCU", "key": "Run", "value": "x"})
    o = OpenThreats(settings); o.add([threat(virus), reg])
    from malryx.settings import norm
    o.scanned({norm(virus)}, [], registry=False)            # fausse alerte corrigée par de nouvelles signatures
    assert o.list() == [reg]
    o.refresh()
    assert o.list() == [reg]                                # une clé de registre n'est pas un fichier « disparu »
    o.scanned(set(), [], registry=True)
    assert len(o) == 0


def test_fichier_des_menaces_abime(settings):
    for text in ("", "{", "[1, null, {\"path\": 3}]", "{\"a\": 1}"):
        data_dir("menaces.json").write_text(text)
        OpenThreats(settings).list()


# ---------------------------------------------------------------- historique
def test_historique_abime_et_long(settings):
    for i in range(3000):
        history.add("test", threat(f"C:\\{i}.exe"), "signalé")
    with open(history.HIST, "a", encoding="utf-8") as f:
        f.write("ligne coupée {\n[1]\n{\"date\": \"2026-01-01T00:00:00\"}\n")
    e = history.entries()
    assert e[0]["date"].startswith("2026-01-01") and e[0]["path"] == "" and e[1]["path"] == "C:\\2999.exe"
    assert len(history.entries(limit=None)) == 3001
    history.clear()
    assert history.entries() == []


def test_rapports_limites(monkeypatch):
    shutil.rmtree(history.REPORTS, ignore_errors=True); history.REPORTS.mkdir()
    for i in range(history.KEEP + 5):
        (history.REPORTS / f"analyse_2020{i:04}_000000.json").write_text(json.dumps({"date": "2020-01-01T00:00:00", "summary": {"files": 1}}))
    (history.REPORTS / "analyse_20990101_000000.json").write_text("abîmé")
    history.save_report({"files": 5}, [threat("x\ud800.exe")])           # nom de fichier impossible à écrire en UTF-8
    r = history.reports()
    assert len(list(history.REPORTS.iterdir())) == history.KEEP and r[0]["summary"] == {"files": 5}

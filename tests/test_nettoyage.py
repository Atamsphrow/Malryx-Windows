"""Suppressions : nettoyage, destruction de fichiers, dossiers essentiels. Un fichier de trop effacé ne se rattrape pas."""
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from malryx import cleaner, crashlog, elevate, privacy, winsys

OLD = time.time() - 3 * 86400
links = pytest.mark.skipif(os.name == "nt", reason="les liens demandent des droits particuliers sous Windows")


def wine():
    import ctypes
    return hasattr(ctypes.windll.ntdll, "wine_get_version")


def put(path, data=b"x" * 1000, when=OLD):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (when, when))
    return path


# ---------------------------------------------------------------- nettoyage
@pytest.fixture
def temp(tmp_path, monkeypatch):
    """Dossier temporaire factice. L'âge d'un fichier vient aussi de sa création, impossible à falsifier : on avance l'horloge."""
    d = tmp_path / "Temp"; d.mkdir()
    monkeypatch.setattr(cleaner, "categories", lambda deep=False: {"Fichiers temporaires de l'utilisateur": [d]})
    monkeypatch.setattr(cleaner, "time", SimpleNamespace(time=lambda: time.time() + 2 * 86400))
    return d


def test_temporaires_recents_gardes(temp):
    """Un fichier créé il y a une heure peut servir à une installation en cours."""
    a, b = put(temp / "vieux.tmp"), put(temp / "récent.tmp", when=time.time() + 2 * 86400)
    freed = cleaner.clean(["Fichiers temporaires de l'utilisateur"])
    assert not a.exists() and b.exists() and freed == 1000


def test_programme_en_un_seul_fichier_encore_ouvert(temp, monkeypatch):
    """Malryx portable vit dans Temp\\_MEI… : le nettoyage effaçait ses propres fichiers après 24 h."""
    import psutil
    f = put(temp / "_MEI1234" / "base_library.zip")
    cleaner.clean(["Fichiers temporaires de l'utilisateur"])
    assert f.exists()
    monkeypatch.setattr(psutil, "boot_time", lambda: time.time() + 60)              # reste d'avant le redémarrage
    cleaner.clean(["Fichiers temporaires de l'utilisateur"])
    assert not f.parent.exists()


@links
def test_nettoyage_ne_suit_pas_les_liens(temp, tmp_path):
    precious = put(tmp_path / "Documents" / "these.docx")
    os.symlink(precious.parent, temp / "raccourci"); os.symlink(precious, temp / "lien.docx")
    cleaner.clean(["Fichiers temporaires de l'utilisateur"])
    assert precious.exists()


def test_taille_annoncee_egale_taille_liberee(temp):
    for i in range(30):
        put(temp / f"d{i % 5}" / f"{i}.tmp", b"y" * (i + 1) * 100)
    expected = cleaner.analyse()[0]
    assert cleaner.clean([expected["name"]]) == expected["size"] == sum((i + 1) * 100 for i in range(30))
    assert list(temp.iterdir()) == []


# ---------------------------------------------------------------- destruction
def test_destruction_d_un_dossier(tmp_path):
    d = tmp_path / "secret"
    for n in ("a.txt", "sous/b.txt", "sous/vide.txt"):
        put(d / n, b"" if "vide" in n else b"secret")
    os.chmod(d / "a.txt", 0o444)                                 # lecture seule
    assert privacy.shred([d]) == (3, []) and not d.exists()


@links
def test_destruction_ne_suit_pas_les_liens(tmp_path):
    """Un raccourci vers Documents dans le dossier à détruire entraînait la destruction de Documents."""
    precious = put(tmp_path / "Documents" / "these.docx", b"precieux")
    d = tmp_path / "secret"; put(d / "a.txt")
    os.symlink(precious.parent, d / "docs"); os.symlink(precious, d / "these.docx")
    privacy.shred([d])
    assert precious.read_bytes() == b"precieux" and not d.exists()
    os.symlink(precious, tmp_path / "raccourci")
    privacy.shred([tmp_path / "raccourci"])
    assert precious.read_bytes() == b"precieux" and not os.path.lexists(tmp_path / "raccourci")


@links
def test_destruction_d_un_lien_physique(tmp_path):
    """Écraser un fichier écrase tous ses autres noms : il est gardé et signalé."""
    a = put(tmp_path / "a.txt", b"precieux")
    os.link(a, tmp_path / "b.txt")
    done, errors = privacy.shred([a])
    assert done == 0 and "autre nom" in errors[0] and (tmp_path / "b.txt").read_bytes() == b"precieux"


def test_dossiers_que_malryx_refuse_de_detruire(home, tmp_path):
    for p in (home, home.parent, os.path.abspath(os.sep)):
        assert elevate.forbidden(p)
    assert not elevate.forbidden(tmp_path / "x.txt")


# ---------------------------------------------------------------- parcours des dossiers
def test_departs_imbriques_et_dossier_absent(tmp_path):
    for n in ("a/1", "a/b/2", "c/3"):
        put(tmp_path / n)
    seen = [f.name for _, _, fs in winsys.walk([tmp_path / "a" / "b", tmp_path, tmp_path / "absent", tmp_path]) for f in fs]
    assert sorted(seen) == ["1", "2", "3"]


@links
def test_boucle_de_liens(tmp_path):
    put(tmp_path / "d" / "1"); os.symlink(tmp_path, tmp_path / "d" / "retour")
    assert sum(len(fs) for _, _, fs in winsys.walk([tmp_path])) == 1


@pytest.mark.skipif(os.name != "nt" or wine(), reason="jonctions Windows (Wine ne sait pas en créer)")
def test_jonctions(tmp_path):
    """Jonction en boucle, jonction vers un dossier déjà parcouru, jonction vers l'extérieur (suivie une seule fois)."""
    root, out = tmp_path / "r", tmp_path / "ailleurs"
    put(root / "d" / "1"); put(out / "2")
    for link, target in ((root / "boucle", root), (root / "deja", root / "d"), (root / "j1", out), (root / "j2", out)):
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    assert sorted(f.name for _, _, fs in winsys.walk([root]) for f in fs) == ["1", "2"]
    privacy.shred([root])
    assert (out / "2").exists() and not root.exists()


# ---------------------------------------------------------------- journaux
def test_journal_raccourci(tmp_path):
    f = tmp_path / "x.log"
    f.write_bytes(b"".join(b"ligne %d\n" % i for i in range(20000)))
    size = f.stat().st_size
    crashlog.trim(f, size)
    assert f.stat().st_size == size
    crashlog.trim(f, 10000)
    lines = f.read_bytes().splitlines()
    assert f.stat().st_size <= 5000 and lines[-1] == b"ligne 19999" and lines[0].startswith(b"ligne ")


# ---------------------------------------------------------------- lignes de commande du démarrage
@pytest.mark.skipif(sys.platform != "win32", reason="chemins Windows")
def test_programme_d_une_ligne_de_commande(tmp_path):
    exe = put(tmp_path / "Mon Programme" / "app.exe")
    for cmd in (f'"{exe}" /auto', f"{exe} /auto", str(exe)):
        assert os.path.normcase(winsys._exe_from_command(cmd)) == os.path.normcase(str(exe))

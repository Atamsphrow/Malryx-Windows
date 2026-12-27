"""Recherche de doublons : l'unique exemplaire d'un fichier ne doit jamais être proposé à la suppression."""
import os

import pytest

from malryx import diskspace


def big(p, data=None):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data or os.urandom(200_000))
    return p


def test_dossier_ajoute_deja_couvert(tmp_path):
    """« Ajouter un dossier » avec un sous-dossier de Documents : le fichier était vu deux fois, donc « doublon » de lui-même."""
    docs, photos = tmp_path / "Documents", tmp_path / "Documents" / "Photos"
    big(photos / "unique.bin")
    assert diskspace.find_duplicates([docs, photos]) == []
    assert diskspace.find_duplicates([photos, docs, docs]) == []


def test_vrais_doublons_toujours_trouves(tmp_path):
    a = big(tmp_path / "a" / "x.bin")
    b = big(tmp_path / "b" / "y.bin", a.read_bytes())
    groups = diskspace.find_duplicates([tmp_path, tmp_path / "b"])
    assert len(groups) == 1 and sorted(groups[0]["files"]) == sorted([str(a), str(b)])


def test_lien_physique(tmp_path):
    """Deux noms du même fichier sur le disque : en supprimer un ne libère rien, ce n'est pas un doublon."""
    a = big(tmp_path / "a.bin")
    try:
        os.link(a, tmp_path / "b.bin")
    except OSError:
        pytest.skip("liens physiques non pris en charge ici")
    assert diskspace.find_duplicates([tmp_path]) == []


def test_original_disparu_avant_la_suppression(tmp_path):
    """L'original a été déplacé ou modifié entre la recherche et la suppression : sa copie est alors le dernier exemplaire."""
    a = big(tmp_path / "a.bin")
    big(tmp_path / "b.bin", a.read_bytes())
    g = diskspace.find_duplicates([tmp_path])[0]
    os.remove(g["keep"])
    copies = [f for f in g["files"] if f != g["keep"]]
    safe, kept = diskspace.still_duplicates([(g, copies)])
    assert safe == [] and kept == copies


def test_on_garde_toujours_un_exemplaire(tmp_path):
    a = big(tmp_path / "a.bin")
    for n in "bcd":
        big(tmp_path / f"{n}.bin", a.read_bytes())
    g = diskspace.find_duplicates([tmp_path])[0]
    safe, kept = diskspace.still_duplicates([(g, g["files"])])          # tout est coché
    assert len(safe) == 3 and len(kept) == 1
    (tmp_path / "c.bin").write_bytes(b"modifie depuis la recherche")
    copies = [f for f in g["files"] if f != g["keep"]]
    safe, kept = diskspace.still_duplicates([(g, copies)])
    assert len(safe) == 2 and kept == [str(tmp_path / "c.bin")]


def test_debut_identique_contenu_different(tmp_path):
    head = os.urandom(300_000)
    big(tmp_path / "a.bin", head + b"1" + head)
    big(tmp_path / "b.bin", head + b"2" + head)
    assert diskspace.find_duplicates([tmp_path]) == []


def test_boucle_de_liens(tmp_path):
    """Un lien vers un dossier parent ne doit ni boucler, ni faire voir deux fois le même fichier."""
    a = big(tmp_path / "d" / "a.bin")
    try:
        os.symlink(tmp_path, tmp_path / "d" / "boucle", target_is_directory=True)
    except OSError:
        pytest.skip("liens non pris en charge ici")
    assert diskspace.find_duplicates([tmp_path]) == [] and a.exists()

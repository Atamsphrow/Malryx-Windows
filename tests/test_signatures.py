"""Packs de signatures, mise à jour par le miroir, Protection Web."""
import base64
import functools
import hashlib
import http.server
import io
import json
import os
import shutil
import threading
import time
import zipfile

import pytest

from malryx import elevate, netfetch, packs, sigupdate, webprotect
from malryx.paths import Stopped, data_dir


def cvd(version, body=b"contenu"):
    return f"ClamAV-VDB:01 Jan 2026 00-00 -0500:{version}:100:90:x:y:z:1".encode().ljust(512) + body


def rules(*names):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n in names:
            z.writestr(f"packages/core/{n}.yar", f"rule {n} {{ condition: false }}")
    return b.getvalue()


def manifest(files, date="2026-12-20T03:00:00+00:00"):
    return json.dumps({"generated": date, "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b), "version": 10}
                                                    for n, b in files.items()}}).encode()


def make_pack(path, files, man=None, extra=()):
    with zipfile.ZipFile(path, "w") as z:
        for n, b in {**files, **dict(extra)}.items():
            z.writestr(n, b)
        z.writestr("manifest.json", man or manifest(files))
    return path


FILES = {"main.cvd": cvd(60), "daily.cvd": cvd(27000), "malryx-hashes.bin": b"\1" * 64, "yara-forge-core.zip": rules("a", "b"),
         "web-blocklist.txt": "\n".join(f"0.0.0.0 mal{i}.example.com" for i in range(60)).encode()}


@pytest.fixture
def db(tmp_path):
    shutil.rmtree(data_dir("signatures"), ignore_errors=True)
    d = tmp_path / "bases"; d.mkdir()
    yield d
    shutil.rmtree(data_dir("signatures"), ignore_errors=True)


def test_installer_puis_exporter(db, tmp_path):
    p = make_pack(tmp_path / "malryx-signatures-20261220.zip", FILES)
    (db / "daily.cld").write_bytes(cvd(26000))              # ancienne base mise à jour par ClamAV
    assert packs.inspect(p)["newer"] and packs.installed_date() is None
    assert sorted(packs.install(p, db)) == sorted(FILES)
    assert sorted(f.name for f in db.iterdir()) == ["daily.cvd", "main.cvd"]
    assert sorted(f.name for f in data_dir("signatures", "yara").iterdir()) == ["a.yar", "b.yar"]
    assert packs.installed_date().day == 20 and not packs.inspect(p)["newer"]
    out = packs.export(tmp_path, db)
    assert packs.inspect(out)["files"] == packs.inspect(p)["files"] and out.name == "malryx-signatures-20261220.zip"


def test_exporter_apres_une_mise_a_jour_de_clamav(db, tmp_path):
    """Les bases ne correspondaient plus au manifeste d'origine : l'autre PC refusait le pack (« corrompu »)."""
    packs.install(make_pack(tmp_path / "a.zip", FILES), db)
    (db / "daily.cvd").unlink(); (db / "daily.cld").write_bytes(cvd(27500, b"plus recent"))
    out = packs.export(tmp_path, db)
    inf = packs.inspect(out)
    assert "daily.cld" in inf["files"] and "daily.cvd" not in inf["files"]
    other = tmp_path / "autre pc"
    packs.install(out, other)
    assert sigupdate.cvd_version(other / "daily.cld") == 27500


def test_noms_dangereux_dans_un_pack(db, tmp_path):
    evil = {"../../evil.txt": b"x", "clamd.exe": b"MZ"}
    p = make_pack(tmp_path / "a.zip", FILES, manifest({**FILES, **evil}), evil)
    assert not set(packs.install(p, db)) & set(evil)
    assert not list(tmp_path.rglob("evil.txt")) and not (db / "clamd.exe").exists()


@pytest.mark.parametrize("damage", ["contenu", "coupé", "vide", "sans manifeste", "manifeste faux", "fichier absent"])
def test_pack_abime_refuse_sans_rien_changer(db, tmp_path, damage):
    packs.install(make_pack(tmp_path / "bon.zip", FILES), db)
    before = {f: f.read_bytes() for f in db.iterdir()}
    p = tmp_path / "mauvais.zip"
    if damage == "contenu":
        make_pack(p, {**FILES, "main.cvd": cvd(99)}, manifest(FILES))
    elif damage == "coupé":
        p.write_bytes((tmp_path / "bon.zip").read_bytes()[:-400])
    elif damage == "vide":
        p.write_bytes(b"")
    elif damage == "sans manifeste":
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("photo.jpg", b"x")
    elif damage == "manifeste faux":
        make_pack(p, FILES, b'{"files": ["main.cvd"]}')
    else:
        make_pack(p, {"main.cvd": FILES["main.cvd"]}, manifest(FILES))
    with pytest.raises(packs.PackError):
        packs.install(p, db)
    assert {f: f.read_bytes() for f in db.iterdir()} == before


def test_packs_signes(db, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    monkeypatch.setattr(packs, "public_key", lambda: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    man = manifest(FILES)
    ok = make_pack(tmp_path / "ok.zip", FILES, man, {"manifest.sig": base64.b64encode(key.sign(man))})
    for sig in (None, base64.b64encode(other.sign(man)), b"n'importe quoi"):
        bad = make_pack(tmp_path / "bad.zip", FILES, man, {"manifest.sig": sig} if sig else {})
        with pytest.raises(packs.PackError):
            packs.inspect(bad)
    packs.install(ok, db)
    assert packs.inspect(packs.export(tmp_path, db))["signed"]
    (db / "daily.cvd").write_bytes(cvd(27500))
    with pytest.raises(packs.PackError, match="signé"):         # un pack recréé ici serait refusé partout
        packs.export(tmp_path, db)


def test_regles_retirees_par_un_nouveau_pack(db, tmp_path):
    packs.install(make_pack(tmp_path / "a.zip", FILES), db)
    packs.install(make_pack(tmp_path / "b.zip", {"yara-forge-core.zip": rules("b", "c")}), db)
    assert sorted(f.name for f in data_dir("signatures", "yara").iterdir()) == ["b.yar", "c.yar"]


# ---------------------------------------------------------------- miroir
@pytest.fixture
def mirror(tmp_path, monkeypatch):
    root = tmp_path / "miroir"; root.mkdir()
    seen = []

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append(self.path[1:]); super().do_GET()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(root)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setattr(netfetch, "OFFLINE", False)
    monkeypatch.setattr(sigupdate, "mirror_base", lambda repo: f"http://127.0.0.1:{srv.server_port}")

    def publish(files, man=None):
        for n, b in files.items():
            (root / n).write_bytes(b)
        (root / "manifest.json").write_bytes(man or manifest(files))
        seen.clear()
    publish.seen = seen
    yield publish
    srv.shutdown(); srv.server_close()


def test_miroir(db, mirror):
    mirror(FILES)
    assert sorted(sigupdate.update_from_mirror("x/y", db)) == sorted(FILES)
    mirror(FILES)
    assert sigupdate.update_from_mirror("x/y", db) == [] and mirror.seen == ["manifest.json"]


def test_miroir_connexion_limitee(db, mirror):
    """Un gros fichier remis à plus tard était noté comme installé : il n'était plus jamais téléchargé."""
    mirror(FILES)
    limit = len(FILES["yara-forge-core.zip"]) - 1
    assert "yara-forge-core.zip" not in sigupdate.update_from_mirror("x/y", db, max_size=limit)
    assert "yara-forge-core.zip" in sigupdate.update_from_mirror("x/y", db)


def test_miroir_fichier_errone(db, mirror):
    mirror(FILES)
    sigupdate.update_from_mirror("x/y", db)
    before = (data_dir("signatures") / "malryx-hashes.bin").read_bytes()
    mirror({**FILES, "malryx-hashes.bin": b"\2" * 32}, manifest({**FILES, "malryx-hashes.bin": b"\3" * 32}))
    with pytest.raises(ValueError, match="incorrecte"):
        sigupdate.update_from_mirror("x/y", db)
    assert (data_dir("signatures") / "malryx-hashes.bin").read_bytes() == before


def test_telechargement_annule_ne_laisse_rien(db, mirror):
    mirror(FILES)

    def stop(msg):
        if msg.startswith("main.cvd : "):
            raise Stopped
    with pytest.raises(Stopped):
        sigupdate.update_from_mirror("x/y", db, progress=stop)
    left = [f.name for d in (db, data_dir("signatures")) for f in d.iterdir()]
    assert not [n for n in left if n.endswith((".part", ".new"))]
    assert "main.cvd" in sigupdate.update_from_mirror("x/y", db)


def test_deux_mises_a_jour_en_meme_temps(settings, monkeypatch):
    settings.data["offline"] = False
    runs = []

    def slow(*a):
        runs.append(1); time.sleep(0.4)
        return True, "à jour"
    monkeypatch.setattr(sigupdate, "_update", slow)
    got = []
    ts = [threading.Thread(target=lambda: got.append(sigupdate.update_all(None, settings))) for _ in range(3)]
    for t in ts:
        t.start(); time.sleep(0.05)
    for t in ts:
        t.join()
    assert len(runs) == 1 and got == [(True, "à jour")] * 3
    sigupdate.update_all(None, settings)
    assert len(runs) == 2


# ---------------------------------------------------------------- Protection Web
LIST = [f"mal{i}.example.com" for i in range(60)]


@pytest.fixture
def hosts(tmp_path, monkeypatch):
    f = tmp_path / "hosts"
    f.write_bytes(b"# caf\xe9 du r\xe9seau\n127.0.0.1 localhost\n10.0.0.5 serveur.maison\n")
    monkeypatch.setattr(webprotect, "HOSTS", f)
    monkeypatch.setattr(webprotect, "_state", (None, False))
    for x in (webprotect.user_list(), webprotect.allowed_list(), webprotect.cached_list()):
        x.unlink(missing_ok=True)
    webprotect.cached_list().write_text("\n".join(LIST), encoding="utf-8")
    os.utime(webprotect.cached_list(), (4e9, 4e9))          # plus récente que celle livrée avec l'application
    yield f
    webprotect.cached_list().unlink(missing_ok=True)


def test_protection_web_aller_retour(hosts):
    before = hosts.read_bytes()
    assert webprotect.apply(True) == 60 and webprotect.is_enabled() and not webprotect.outdated()
    assert b"0.0.0.0 mal7.example.com" in hosts.read_bytes() and b"10.0.0.5 serveur.maison" in hosts.read_bytes()
    assert webprotect.foreign_entries() == ["10.0.0.5 serveur.maison"]
    webprotect.apply(True)
    assert hosts.read_bytes().count(webprotect.BEGIN.encode()) == 1
    webprotect.apply(False)
    assert not webprotect.is_enabled() and hosts.read_bytes().replace(b"\r\n", b"\n") == before


def test_fin_du_bloc_effacee(hosts):
    """Sans la ligne de fin, tout ce que l'utilisateur avait ajouté dessous disparaissait."""
    webprotect.apply(True)
    text = hosts.read_bytes().replace(webprotect.END.encode(), b"") + b"10.0.0.9 imprimante\n"
    hosts.write_bytes(text)
    webprotect.apply(False)
    assert b"10.0.0.9 imprimante" in hosts.read_bytes() and b"mal7" not in hosts.read_bytes()


def test_fichier_hosts_en_lecture_seule(hosts):
    os.chmod(hosts, 0o444)
    assert webprotect.apply(True) == 60 and webprotect.is_enabled()


def test_bloquer_et_debloquer_un_site(hosts):
    assert webprotect.add_custom(" https://Mauvais-Site.com:8080/page?x=1 ") == "mauvais-site.com"
    assert "mauvais-site.com" in webprotect.domains() and webprotect.custom() == ["mauvais-site.com"]
    webprotect.unblock("mauvais-site.com")
    assert webprotect.custom() == []
    webprotect.unblock("mal3.example.com")                  # dans la liste officielle, mais faux positif pour l'utilisateur
    assert "mal3.example.com" not in webprotect.domains() and len(webprotect.domains()) == 59
    webprotect.add_custom("mal3.example.com")
    assert "mal3.example.com" in webprotect.domains()
    for wrong in ("", "pas un site", "localhost", "a..b.com", "1.2.3.4"):
        with pytest.raises(ValueError):
            webprotect.site(wrong)


def test_autorisation_demandee_une_fois(hosts, monkeypatch):
    """Activer la Protection Web relançait tout Malryx en administrateur."""
    asked, real = [], webprotect.write_hosts

    def denied(names):
        raise PermissionError(13, "Accès refusé")

    def admin(op, **data):
        asked.append(op); real(data["domains"])
    monkeypatch.setattr(webprotect, "write_hosts", denied)
    monkeypatch.setattr(elevate, "available", lambda: True)
    monkeypatch.setattr(elevate, "run", admin)
    assert webprotect.switch(True) == 60 and webprotect.is_enabled() and asked == ["web"]
    webprotect.switch(False)
    assert not webprotect.is_enabled() and asked == ["web"] * 2
    monkeypatch.setattr(elevate, "run", lambda op, **d: 0)          # un autre antivirus protège le fichier
    with pytest.raises(OSError, match="protège"):
        webprotect.switch(True)


def test_la_liste_web_la_plus_recente_est_utilisee(hosts, tmp_path, monkeypatch):
    """La liste livrée est téléchargée le jour de la compilation, mais elle passait pour aussi vieille que le pack de signatures."""
    from datetime import datetime, timezone
    app = tmp_path / "app"
    (app / "vendor" / "blocklist").mkdir(parents=True); (app / "signatures").mkdir()
    (app / "signatures" / "manifest.json").write_text('{"generated": "2026-12-06T20:21+00:00"}')
    monkeypatch.setattr(webprotect, "resource", lambda *p: app.joinpath(*p))
    monkeypatch.setattr(webprotect, "data_dir", lambda *p: tmp_path.joinpath("donnees", *p))
    webprotect.cached_list().parent.mkdir()
    webprotect.cached_list().write_text("ancienne.example.com\n")
    day = datetime(2026, 12, 10, tzinfo=timezone.utc).timestamp(); os.utime(webprotect.cached_list(), (day, day))
    shipped = app / "vendor" / "blocklist" / "hosts.txt"
    shipped.write_text("du-pack.example.com\n")
    assert webprotect.domains() == {"ancienne.example.com"}
    shipped.write_text(f"{webprotect.DATED}2026-12-26T18:00+00:00\nlivree.example.com\n")
    assert webprotect.domains() == {"livree.example.com"} and webprotect.embedded_count() == 1
    day = datetime(2026, 12, 28, tzinfo=timezone.utc).timestamp(); os.utime(webprotect.cached_list(), (day, day))
    assert webprotect.domains() == {"ancienne.example.com"}


def test_liste_absente_telechargee(hosts, monkeypatch):
    webprotect.cached_list().unlink()
    monkeypatch.setattr(webprotect, "_main_list", lambda: webprotect.cached_list() if webprotect.cached_list().exists() else None)
    answers = iter([OSError("HTTP Error 410: Gone"), b"<html>erreur</html>", "\n".join(LIST).encode()])

    def reply(url, **k):
        r = next(answers)
        if isinstance(r, Exception):
            raise r
        return io.BytesIO(r)
    monkeypatch.setattr(netfetch, "open_url", reply)
    assert webprotect.switch(True) == 60

"""Téléphones Android : un faux adb envoie les commandes à un vrai shell, comme le téléphone."""
import os
import shlex
import subprocess

import pytest

from malryx import android
from malryx.engine import MALWARE

BAD = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"       # fichier de test standard, inoffensif


class Phone(android.Adb):
    """« adb shell a b c » recolle ses arguments en une seule ligne, exécutée par le shell du téléphone."""
    def __init__(self, root):
        self.root, self.plugged, self.broken = root, True, set()
        self.apps = {}              # nom -> (contenu de l'apk, magasin)
        self.access = "null"
        self.replies = {}
        for d in android.STORAGE:
            (root / d.lstrip("/")).mkdir(parents=True)

    def run(self, *args, serial=None, timeout=60):
        if args[0] == "devices":
            return "List of devices attached\n" + ("S1 device model:Pixel\n" if self.plugged else "")
        if not self.plugged:
            return ""
        if args[0] == "pull":
            if args[1] in self.broken:
                raise subprocess.TimeoutExpired("adb", timeout)
            name = args[1].removeprefix("/data/app/").removesuffix("/base.apk")
            data = self.apps[name][0] if name in self.apps else (self.root / args[1].lstrip("/")).read_bytes()
            with open(args[2], "wb") as f:
                f.write(data)
            return ""
        line = " ".join(args[1:])
        cmd = shlex.split(line)
        if cmd[0] == "find" and os.name == "nt":
            return ""
        if cmd[0] == "find":
            r = subprocess.run(["sh", "-c", line.replace("/sdcard", str(self.root / "sdcard"))], capture_output=True, text=True)
            return r.stdout.replace(str(self.root), "")
        if cmd[:2] == ["pm", "list"]:
            return "".join(f"package:/data/app/{n}/base.apk={n}  installer={i}\n" for n, (_, i) in self.apps.items())
        if cmd[:2] == ["pm", "uninstall"]:
            return self.replies.get(cmd[-1], "Success") + "\n"
        return self.access + "\n" if cmd[0] == "settings" else ""


@pytest.fixture
def phone(tmp_path):
    return Phone(tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="le shell du téléphone est simulé par celui de Linux")
def test_le_stockage_est_vraiment_analyse(phone, engine):
    """La parenthèse de la commande n'était pas protégée : le téléphone répondait une erreur, et Malryx « 0 élément »."""
    root = phone.root / "sdcard"
    (root / "Download/jeu gratuit (1).apk").write_bytes(BAD)
    (root / "Documents/PHOTO.EXE").write_bytes(b"MZ")
    (root / "Download/photo.jpg").write_bytes(b"x")
    (root / "Android/media/l'app's.zip").write_bytes(b"PK")
    got, failed = android.scan_device(phone, engine, "S1", storage=True)
    assert sorted(r["path"] for r in got) == ["/sdcard/Android/media/l'app's.zip", "/sdcard/Documents/PHOTO.EXE",
                                              "/sdcard/Download/jeu gratuit (1).apk"]
    assert [r["path"] for r in got if r["verdict"] == MALWARE] == ["/sdcard/Download/jeu gratuit (1).apk"] and not failed


def test_une_application_illisible_n_arrete_pas_l_analyse(phone, engine):
    phone.apps = {f"app.{i}": (BAD if i == 4 else b"PK", "com.android.vending") for i in range(5)}
    phone.broken.add("/data/app/app.1/base.apk")
    got, failed = android.scan_device(phone, engine, "S1")
    assert [r["package"] for r in got] == ["app.0", "app.2", "app.3", "app.4"] and failed == ["app.1"]
    assert [r["package"] for r in got if r["verdict"] == MALWARE] == ["app.4"]


def test_telephone_debranche_pendant_l_analyse(phone, engine):
    """Les applications restantes étaient déclarées saines sans avoir été lues."""
    phone.apps = {f"app.{i}": (b"PK", "com.android.vending") for i in range(5)}
    seen = []

    def found(r):
        seen.append(r); phone.plugged = len(seen) < 2
    with pytest.raises(android.Unplugged):
        android.scan_device(phone, engine, "S1", on_result=found)
    assert len(seen) == 2


def test_accessibilite_du_bon_programme(phone, engine):
    """« com.banque » était signalée parce que « com.banque.lecteur » lit l'écran."""
    phone.apps = {n: (b"PK", "com.android.vending") for n in ("com.banque", "com.banque.lecteur")}
    phone.access = "com.banque.lecteur/com.banque.lecteur.Service:com.google.talkback/x.Y"
    got = {r["package"]: r for r in android.scan_device(phone, engine, "S1")[0]}
    assert not any("accessibilité" in x for x in got["com.banque"]["reasons"])
    assert any("accessibilité" in x for x in got["com.banque.lecteur"]["reasons"])


def test_desinstallation_verifiee(phone):
    phone.replies["tenace"] = "Failure [DELETE_FAILED_DEVICE_POLICY_MANAGER]"
    assert phone.uninstall("S1", "normale") == (True, "Success")
    assert phone.uninstall("S1", "tenace")[0] is False


def test_noms_acceptes_par_windows(tmp_path):
    for name in ("a:b?.apk", "x\\y/z.apk", "é" * 300 + ".exe", "fin. .apk ", 'g"<>|.zip'):
        p = android._local(tmp_path, name)
        p.write_bytes(b"x")
        assert p.parent == tmp_path and not set('<>:"/\\|?*') & set(p.name) and p.suffix.strip() == os.path.splitext(name.strip())[1]


def test_page_appareils(phone, app, qapp, dialogs, tmp_path):
    """La sélection survivait 6 secondes, puis l'actualisation l'effaçait ; l'analyse suivait le téléphone affiché, pas l'analysé."""
    from conftest import spin
    from malryx.gui.pages_devices import DevicesPage
    app.adb = phone
    page = DevicesPage(app)
    keys = [tmp_path / "clé 1", tmp_path / "clé 2"]
    page._devices_loaded(([{"serial": "S1", "model": "Pixel", "state": "device"}], keys))
    page.usb.item(1).setSelected(True)
    page._devices_loaded(([{"serial": "S1", "model": "Pixel", "state": "device"}], list(keys)))
    page._scan_usb()
    assert app.calls == [("start_scan", "personnalisée", [str(keys[1])])]
    two = [{"serial": "S1", "model": "Pixel", "state": "device"}, {"serial": "S2", "model": "Galaxy", "state": "unauthorized"}]
    page._devices_loaded((two, keys)); page.phones.setCurrentRow(1)
    page._devices_loaded((two, keys))
    assert page.phones.currentRow() == 1 and page.right.currentIndex() == 0         # la sélection revenait au premier téléphone
    page._devices_loaded((two[:1], keys))
    assert page.phones.currentRow() == 0 and page.right.currentIndex() == 1
    phone.apps = {"mauvaise": (BAD, "null"), "bonne": (b"PK", "com.android.vending")}
    page._scan_phone()
    assert spin(qapp, lambda: page.a_stop.isHidden()), page.p_lab.text()
    assert page.r_title.text() == "Applications (2)" and "1 malveillant(s)" in page.p_lab.text(), page.p_lab.text()
    assert page.table.rowCount() == 1 and app.notes          # « À risque seulement » est coché au départ
    page.only_risk.setChecked(False)
    assert page.table.rowCount() == 2
    phone.replies["mauvaise"] = "Failure [DELETE_FAILED_DEVICE_POLICY_MANAGER]"
    page.table.selectAll()
    page._uninstall()
    assert spin(qapp, lambda: page.un_btn.isEnabled())
    assert [d["package"] for _, d in page.table.all_data()] == ["mauvaise"] and "administrateur de l'appareil" in dialogs.last

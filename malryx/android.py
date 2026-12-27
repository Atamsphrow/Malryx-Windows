"""Scan d'appareils Android connectés en USB via ADB (débogage USB requis)."""
import re
import shlex
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from .engine import MALWARE, SUSPECT
from .paths import IS_WIN, find_tool

NO_WINDOW = 0x08000000 if IS_WIN else 0

# Permissions souvent abusées par les malwares Android (banking trojans, stalkerware, spyware)
RISKY_PERMS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": 25,
    "android.permission.BIND_DEVICE_ADMIN": 20,
    "android.permission.SEND_SMS": 15,
    "android.permission.RECEIVE_SMS": 10,
    "android.permission.READ_SMS": 15,
    "android.permission.REQUEST_INSTALL_PACKAGES": 10,
    "android.permission.SYSTEM_ALERT_WINDOW": 10,
    "android.permission.READ_CALL_LOG": 10,
    "android.permission.RECORD_AUDIO": 5,
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": 10,
    "android.permission.QUERY_ALL_PACKAGES": 5,
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": 5,
}
TRUSTED_INSTALLERS = {          # magasins officiels : Google, Samsung, Huawei, Xiaomi, Oppo, Vivo, Amazon, F-Droid
    "com.android.vending", "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.xiaomi.market", "com.xiaomi.mipicks",
    "com.heytap.market", "com.oppo.market", "com.vivo.appstore", "com.bbk.appstore", "com.amazon.venezia", "org.fdroid.fdroid",
    "com.sec.android.easyMover"}
STORAGE = ("/sdcard/Download", "/sdcard/Documents", "/sdcard/Android/media")
STORAGE_TYPES = ("apk", "exe", "dex", "sh", "jar", "zip")


class Unplugged(RuntimeError):
    def __init__(self):
        super().__init__("le téléphone ne répond plus : vérifiez le câble, déverrouillez-le puis recommencez")


class Adb:
    def __init__(self, adb=None):
        self.adb = adb or find_tool("adb", "adb")
        if not self.adb:
            raise RuntimeError("ADB n'est pas embarqué dans cette version.")

    def run(self, *args, serial=None, timeout=60):
        cmd = [self.adb] + (["-s", serial] if serial else []) + list(args)
        r = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout,
                           encoding="utf-8", errors="ignore", creationflags=NO_WINDOW)
        return r.stdout

    def shell(self, *args, serial, timeout=60):
        """adb recolle les arguments en une seule ligne pour le téléphone : sans guillemets, une parenthèse ou une espace
        faisait échouer la commande sans le dire (l'analyse du stockage ne trouvait jamais rien)."""
        return self.run("shell", shlex.join(args), serial=serial, timeout=timeout)

    def devices(self):
        devs = []
        for line in self.run("devices", "-l").splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] in ("device", "unauthorized", "offline"):
                model = next((p.split(":", 1)[1] for p in parts if p.startswith("model:")), "?")
                devs.append({"serial": parts[0], "model": model, "state": parts[1]})
        return devs

    def connected(self, serial):
        try:
            return any(d["serial"] == serial and d["state"] == "device" for d in self.devices())
        except (OSError, subprocess.SubprocessError):
            return False

    def device_info(self, serial):
        keys = {"ro.product.manufacturer": "fabricant", "ro.product.model": "modele",
                "ro.build.version.release": "android", "ro.build.version.security_patch": "correctif"}
        out = self.shell("getprop", serial=serial, timeout=20)
        info = {}
        for k, label in keys.items():
            m = re.search(r"\[" + re.escape(k) + r"\]: \[(.*?)\]", out)
            info[label] = m.group(1) if m else "?"
        info["root"] = bool(self.shell("which", "su", serial=serial, timeout=10).strip())
        info["sources_inconnues"] = self.shell("settings", "get", "secure", "install_non_market_apps", serial=serial, timeout=10).strip() == "1"
        return info

    def kill_server(self):
        try:
            self.run("kill-server", timeout=10)
        except Exception:
            pass

    def packages(self, serial, include_system=False):
        out = self.shell("pm", "list", "packages", "-f", "-i", *([] if include_system else ["-3"]), serial=serial)
        pkgs = []
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("package:"):
                continue
            line = line[len("package:"):]
            installer = None
            if "  installer=" in line:
                line, installer = line.split("  installer=", 1)
                installer = None if installer.strip() in ("", "null") else installer.strip()
            apk, name = line.rsplit("=", 1)
            pkgs.append({"name": name, "apk": apk, "installer": installer})
        return pkgs

    def permissions(self, serial, pkg):
        out = self.shell("dumpsys", "package", pkg, serial=serial)
        return set(re.findall(r"(android\.permission\.[A-Z_]+)", out))

    def accessibility_services(self, serial):
        """Applications qui peuvent lire l'écran et cliquer à la place de l'utilisateur (« app/service:app/service »)."""
        out = self.shell("settings", "get", "secure", "enabled_accessibility_services", serial=serial)
        return {s.split("/")[0].strip() for s in out.split(":") if "/" in s}

    def pull(self, serial, remote, local):
        self.run("pull", remote, str(local), serial=serial, timeout=300)
        return Path(local).exists()

    def uninstall(self, serial, pkg):
        """Renvoie (réussie, réponse du téléphone)."""
        out = self.shell("pm", "uninstall", "--user", "0", pkg, serial=serial).strip()
        return out.endswith("Success"), out or "pas de réponse"


def _local(workdir, name):
    """Nom utilisable sous Windows, qui garde l'extension (et les doubles extensions trompeuses)."""
    return Path(workdir) / re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name)[-120:].rstrip(". ")


def scan_app(adb, engine, serial, pkg, workdir, acc_services=()):
    score, reasons = 0, []
    perms = adb.permissions(serial, pkg["name"])
    risky = [p for p in perms if p in RISKY_PERMS]
    score += sum(RISKY_PERMS[p] for p in risky)
    if risky:
        reasons.append("permissions sensibles : " + ", ".join(p.split(".")[-1] for p in sorted(risky)))
    if pkg["installer"] not in TRUSTED_INSTALLERS:
        score += 15
        reasons.append(f"installée hors store officiel (installer={pkg['installer']})")
    if pkg["name"] in acc_services:
        score += 25
        reasons.append("service d'accessibilité ACTIVÉ (peut lire l'écran et cliquer)")

    local = _local(workdir, f"{pkg['name']}.apk")
    if adb.pull(serial, pkg["apk"], local):
        res = engine.scan_file(local, extra_score=score, extra_reasons=reasons)
        if res["verdict"] != MALWARE and res["score"] >= max(60, engine.settings.threshold):
            res["verdict"] = SUSPECT; res["threat"] = "Comportement à risque"
        elif res["verdict"] == SUSPECT and res["score"] < 60:
            res["verdict"] = "OK"; res["threat"] = None
        local.unlink(missing_ok=True)
    elif not adb.connected(serial):
        raise Unplugged()           # sinon toutes les applications suivantes seraient déclarées saines sans avoir été lues
    else:
        res = {"path": pkg["apk"], "sha256": None, "score": score, "reasons": reasons + ["APK non récupérable"],
               "verdict": SUSPECT if score >= 60 else "OK", "threat": None}
    res["package"] = pkg["name"]
    res["device"] = serial
    return res


def scan_device(adb, engine, serial, include_system=False, storage=False, on_result=lambda r: None, cancel=lambda: False,
                progress=lambda i, n, name: None):
    """Applications, puis stockage. Une application qui ne répond pas n'arrête plus toute l'analyse.
    Renvoie (résultats, éléments non analysés)."""
    results, failed = [], []

    def keep(r):
        results.append(r); on_result(r)
    acc = adb.accessibility_services(serial)
    with tempfile.TemporaryDirectory(prefix="malryx_", ignore_cleanup_errors=True) as tmp:
        pkgs = adb.packages(serial, include_system)
        if not pkgs and not adb.connected(serial):
            raise Unplugged()
        for i, pkg in enumerate(pkgs):
            if cancel():
                break
            progress(i, len(pkgs), pkg["name"])
            try:
                keep(scan_app(adb, engine, serial, pkg, tmp, acc))
            except (OSError, subprocess.SubprocessError):       # délai dépassé, fichier illisible…
                if not adb.connected(serial):
                    raise Unplugged()
                failed.append(pkg["name"])
        if storage and not cancel():
            progress(len(pkgs), len(pkgs), "Analyse du stockage (Download, Documents)…")
            failed += scan_storage(adb, engine, serial, tmp, keep, cancel)
    return results, failed


def scan_storage(adb, engine, serial, tmp, on_result=lambda r: None, cancel=lambda: False):
    """Récupère les fichiers à risque du stockage partagé (APK, scripts, exécutables) et les analyse.
    Renvoie les chemins qui n'ont pas pu être lus."""
    names = [x for ext in STORAGE_TYPES for x in ("-o", "-iname", f"*.{ext}")][1:]
    out = adb.shell("find", *STORAGE, "-type", "f", "(", *names, ")", serial=serial, timeout=120)
    failed = []
    for i, remote in enumerate(ln.strip("\r") for ln in out.split("\n") if ln.startswith("/")):
        if cancel():
            break
        local = _local(tmp, f"f{i}_{PurePosixPath(remote).name}")
        try:
            if not adb.pull(serial, remote, local):
                raise OSError(remote)
            r = engine.scan_file(local)
            r["path"], r["device"] = remote, serial
            local.unlink(missing_ok=True)
            on_result(r)
        except (OSError, subprocess.SubprocessError):
            if not adb.connected(serial):
                raise Unplugged()
            failed.append(remote)
    return failed

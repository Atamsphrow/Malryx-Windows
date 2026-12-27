"""Désinstallation complète : supprime tout ce que Malryx a écrit sur le PC et annule ce qu'il a modifié dans Windows.

Lancé par le désinstallateur (installer/Malryx.iss) AVANT la suppression du programme, ou à la main avec l'exe
portable : Malryx.exe --uninstall-cleanup

  Supprimé : données (%LOCALAPPDATA%\\Malryx, quarantaine comprise, et dossiers de secours de ClamAV), fichiers-appâts,
             rapports de diagnostic du Bureau, fichiers temporaires, clés de registre, bloc du fichier hosts,
             pilote noyau et son certificat de test.
  Annulé   : réglages de confidentialité (valeurs d'origine). Les programmes que l'utilisateur avait retirés du
             démarrage sont rendus à Windows en restant DÉSACTIVÉS (Gestionnaire des tâches → Démarrage).

Tous les profils Windows sont traités quand le processus est administrateur (c'est le cas du désinstallateur, qui
peut tourner sous un autre compte que celui de l'utilisateur). Une étape en échec n'empêche jamais les suivantes.
Ce module ne doit pas appeler data_dir(), qui recrée le dossier de données.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

from .paths import APP_NAME, IS_WIN

NO_WINDOW = 0x08000000
RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
PROFILES = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
OWN_KEYS = (r"Software\Classes\*\shell\Malryx", r"Software\Classes\Directory\shell\Malryx",
            r"Software\Classes\Drive\shell\Malryx", r"Software\Malryx",
            r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\Malryx.AntiMalware")
V1_UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{7C9E2A54-3B1D-4F6E-A2C5-9D8B1E4F7A03}_is1"
OWN_PROCS = {"malryx.exe", "clamd.exe", "freshclam.exe", "adb.exe"}
DISABLED = b"\x03" + b"\0" * 11             # StartupApproved : élément désactivé
DRIVER, DRIVER_CERT = "MalryxFlt", "CN=Malryx Driver Test"
TMP_HIVE = "MalryxUninstall"


class Report:
    def __init__(self):
        self.done, self.errors, self.reboot = [], [], []

    def ok(self, msg):
        self.done.append(msg)

    def step(self, name, fn, *args):
        try:
            return fn(*args)
        except Exception as e:
            self.errors.append(f"{name} : {type(e).__name__}: {e}")
            return None

    def as_dict(self):
        return {"ok": not self.errors, "supprimé": self.done, "erreurs": self.errors, "au redémarrage": self.reboot}


def _run(*cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout,
                          creationflags=NO_WINDOW if IS_WIN else 0).returncode


# ---------------------------------------------------------------------------- fichiers
def _long(p):
    p = str(p)
    return "\\\\?\\" + p if IS_WIN and re.match(r"^[A-Za-z]:\\", p) else p


def _force(fn, path, _exc):
    """Fichier en lecture seule : on retire l'attribut et on réessaie."""
    try:
        os.chmod(path, stat.S_IWRITE)
        fn(path)
    except OSError:
        pass


def _delete(path, rep):
    """Supprime un fichier ou un dossier ; ce qui reste verrouillé est supprimé par Windows au redémarrage."""
    path = Path(path)
    if not os.path.lexists(path):
        return
    for wait in (0, 0.5, 1, 2):         # un antivirus ou un processus qui se termine peut garder un fichier ouvert
        time.sleep(wait)
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(_long(path), onerror=_force)
        else:
            try:
                os.remove(path)
            except OSError:
                _force(os.remove, str(path), None)
        if not os.path.lexists(path):
            rep.ok(str(path))
            return
    left = [str(p) for p in sorted(path.rglob("*"), reverse=True)] + [str(path)] if path.is_dir() else [str(path)]
    if IS_WIN:
        import ctypes
        if all([ctypes.windll.kernel32.MoveFileExW(p, None, 4) for p in left]):   # MOVEFILE_DELAY_UNTIL_REBOOT
            rep.reboot.append(str(path))
            return
    rep.errors.append(f"{path} : {len(left)} élément(s) impossible(s) à supprimer")


# ---------------------------------------------------------------------------- registre
def _get(root, key, name):
    import winreg
    try:
        with winreg.OpenKey(root, key) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def _values(root, key):
    import winreg
    out = {}
    try:
        with winreg.OpenKey(root, key) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                n, v, t = winreg.EnumValue(k, i)
                out[n] = (v, t)
    except OSError:
        pass
    return out


def _subkeys(root, key):
    import winreg
    try:
        with winreg.OpenKey(root, key) as k:
            return [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
    except OSError:
        return []


def _set(root, key, name, value, kind):
    import winreg
    with winreg.CreateKeyEx(root, key, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, kind, value)


def _del_value(root, key, name):
    import winreg
    try:
        with winreg.OpenKey(root, key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        return True
    except FileNotFoundError:
        return False


def _del_tree(root, key):
    import winreg
    for s in _subkeys(root, key):
        _del_tree(root, key + "\\" + s)
    try:
        winreg.DeleteKey(root, key)
        return True
    except FileNotFoundError:
        return False


# ---------------------------------------------------------------------------- profils Windows
class Profile:
    """Un compte Windows : ses dossiers et sa partie du registre (HKCU, ou HKEY_USERS\\<SID> pour les autres comptes)."""
    def __init__(self, home, local=None, roaming=None, temp=None, root=None, prefix=""):
        self.home = Path(home)
        self.local = Path(local or self.home / "AppData" / "Local")
        self.roaming = Path(roaming or self.home / "AppData" / "Roaming")
        self.temp = Path(temp or self.local / "Temp")
        self.root, self.prefix = root, prefix
        self.data = self.local / APP_NAME

    def key(self, k):
        return self.prefix + k


def current_profile():
    env = os.environ.get
    root = None
    if IS_WIN:
        import winreg
        root = winreg.HKEY_CURRENT_USER
    return Profile(Path.home(), env("LOCALAPPDATA"), env("APPDATA"), env("TEMP"), root)


def other_profiles(rep, handle):
    """Appelle handle(profil) pour chaque autre compte du PC (administrateur seulement)."""
    import winreg
    mine = os.path.normcase(str(Path.home()))
    loaded = {s.lower() for s in _subkeys(winreg.HKEY_USERS, "")}
    for sid in _subkeys(winreg.HKEY_LOCAL_MACHINE, PROFILES):
        home = _get(winreg.HKEY_LOCAL_MACHINE, PROFILES + "\\" + sid, "ProfileImagePath")
        if not home or not sid.startswith(("S-1-5-21-", "S-1-12-1-")):
            continue
        home = os.path.expandvars(home)
        if os.path.normcase(home) == mine:
            continue
        if sid.lower() in loaded:
            handle(Profile(home, root=winreg.HKEY_USERS, prefix=sid + "\\"))
        elif (Path(home) / "AppData" / "Local" / APP_NAME).exists():
            # session fermée : on charge sa ruche le temps du nettoyage (seulement si ce compte a utilisé Malryx)
            if _run("reg", "load", f"HKU\\{TMP_HIVE}", str(Path(home) / "NTUSER.DAT")) != 0:
                rep.errors.append(f"registre du compte {Path(home).name} inaccessible")
                handle(Profile(home))
                continue
            try:
                handle(Profile(home, root=winreg.HKEY_USERS, prefix=TMP_HIVE + "\\"))
            finally:
                _run("reg", "unload", f"HKU\\{TMP_HIVE}")


# ---------------------------------------------------------------------------- étapes
def stop_app(rep, install_dir, data_dirs):
    """Ferme Malryx proprement (il réveille alors les applications en veille), puis arrête ce qui reste.
    Seuls les programmes lancés depuis les dossiers de Malryx sont concernés, jamais un ClamAV installé à part."""
    import psutil
    roots = tuple(os.path.normcase(str(d)).rstrip("\\/") + os.sep for d in data_dirs + ([install_dir] if install_dir else []))
    try:
        me = {os.getpid()} | {p.pid for p in psutil.Process().parents()}
    except psutil.Error:
        me = {os.getpid()}

    def ours():
        out = []
        for p in psutil.process_iter(["name", "exe"]):
            if (p.pid not in me and (p.info["name"] or "").lower() in OWN_PROCS
                    and os.path.normcase(p.info["exe"] or "").startswith(roots)):
                out.append(p)
        return out
    if not ours():
        return
    if IS_WIN:
        try:            # canal local de l'instance ouverte (voir MainWindow._remote)
            with open(rf"\\.\pipe\Malryx-{os.environ.get('USERNAME', 'u')}", "r+b", buffering=0) as pipe:
                pipe.write(b"quit")
            end = time.time() + 25
            while time.time() < end and any((p.info["name"] or "").lower() == "malryx.exe" for p in ours()):
                time.sleep(0.5)
        except OSError:
            pass
    left = ours()
    for p in left:
        try:
            p.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(left, timeout=10)
    rep.ok("Malryx et ses moteurs arrêtés")


def clean_hosts(rep):
    from . import webprotect
    if webprotect.is_enabled():
        try:
            os.chmod(webprotect.HOSTS, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        webprotect.apply(False)
        rep.ok("protection Web retirée du fichier hosts")


def remove_driver(rep):
    import winreg
    sysfile = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / f"{DRIVER}.sys"
    service = _get(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{DRIVER}", "Type") is not None
    if service:
        _run("fltmc", "unload", DRIVER)
        if _run("sc", "delete", DRIVER) != 0:
            raise OSError("le service du pilote noyau n'a pas pu être supprimé")
        rep.ok("pilote noyau désinstallé")
    _delete(sysfile, rep)
    # le certificat de test était approuvé comme autorité RACINE : il ne doit pas rester sur le PC
    script = ("$c = Get-ChildItem Cert:\\LocalMachine\\My, Cert:\\LocalMachine\\Root, Cert:\\LocalMachine\\TrustedPublisher "
              f"| Where-Object {{ $_.Subject -eq '{DRIVER_CERT}' }}; $c | Where-Object HasPrivateKey | Remove-Item -DeleteKey; "
              "$c | Where-Object { Test-Path $_.PSPath } | Remove-Item; if ($c) { exit 7 }")
    code = _run("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
    if code == 7:
        rep.ok("certificat de test du pilote supprimé")


def _blocked(p):
    """Éléments de démarrage retirés parce qu'ils étaient malveillants : jamais rendus à Windows."""
    names = set()
    try:
        names |= {str(n).lower() for n in json.loads((p.data / "demarrage_bloque.json").read_text(encoding="utf-8"))}
    except (OSError, ValueError):
        pass
    try:        # versions ≤ 3.0.2 : seule trace, l'historique
        for line in (p.data / "historique.jsonl").read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("source") == "Protection du démarrage" and e.get("verdict") == "MALVEILLANT" and e.get("path"):
                names |= {str(e["path"]).lower(), re.split(r"[\\/]", str(e["path"]))[-1].lower()}
    except OSError:
        pass
    return names


def restore_startup(p, rep):
    """Rend à Windows les éléments de démarrage désactivés par l'utilisateur, dans l'état « Désactivé ». Seuls Run et les
    dossiers Démarrage connaissent cet état : ce qui était lancé une seule fois (RunOnce) ou imposé n'est pas rendu."""
    import winreg
    from .winsys import RUN_KEYS, _exe_from_command, startup_folder
    bad = _blocked(p)

    def give_back(name, root, approved, put):
        try:
            _set(root, approved, name, DISABLED, winreg.REG_BINARY)      # désactivé AVANT d'exister
            put()
            rep.ok(f"démarrage : « {name} » rendu à Windows (désactivé)")
        except OSError as e:                # par exemple HKLM sans droits administrateur : on continue avec les autres
            rep.errors.append(f"démarrage : « {name} » non rendu à Windows ({e.strerror or e})")

    for hive, key, store, approved in RUN_KEYS:
        root, pre = (p.root, p.prefix) if hive == "HKCU" else (winreg.HKEY_LOCAL_MACHINE, "")
        saved = _values(p.root, p.key(rf"Software\Malryx\DisabledAutoruns\{hive}\{store}".rstrip("\\")))
        for name, (cmd, kind) in saved.items() if approved else ():
            exe = (_exe_from_command(cmd) or "").lower()
            if name != "Malryx" and name.lower() not in bad and exe not in bad and _get(root, pre + key, name) is None:
                give_back(name, root, pre + APPROVED + "\\" + approved, lambda: _set(root, pre + key, name, cmd, kind))
    folder = p.data / "demarrage_desactive"
    startup = p.roaming / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    for src, dst, root, pre in ((folder, startup, p.root, p.prefix), (folder / "tous", startup_folder(True), winreg.HKEY_LOCAL_MACHINE, "")):
        for f in [f for f in src.iterdir() if f.is_file()] if src.is_dir() else []:
            if f.name.lower() not in bad and not (dst / f.name).exists():
                dst.mkdir(parents=True, exist_ok=True)
                give_back(f.name, root, pre + APPROVED + r"\StartupFolder", lambda: shutil.move(str(f), str(dst / f.name)))


def restore_privacy(p, rep):
    """Remet la valeur d'origine des réglages de confidentialité, sauf si elle a été changée ailleurs depuis."""
    import winreg
    f = p.data / "confidentialite_sauvegarde.json"
    if not f.exists():
        return
    saved = json.loads(f.read_text(encoding="utf-8"))
    if not isinstance(saved, dict):
        return
    from .privacy import TWEAKS
    for tid, _, _, hive, key, name, private, _ in TWEAKS:
        if tid not in saved:
            continue
        old = saved[tid]
        if hive == "SERVICE":
            if _get(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{key}", "Start") != 4 or old == 4:
                continue
            if _run("sc", "config", key, "start=", {3: "demand"}.get(old, "auto")) != 0:
                rep.errors.append(f"service {key} : droits administrateur requis")
                continue
            _run("sc", "start", key)
        else:
            root, k = (p.root, p.key(key)) if hive == "HKCU" else (winreg.HKEY_LOCAL_MACHINE, key)
            if _get(root, k, name) != private:
                continue
            if old is None:
                _del_value(root, k, name)
            else:
                _set(root, k, name, int(old), winreg.REG_DWORD)
        rep.ok(f"confidentialité : réglage « {tid} » d'origine rétabli")


def clean_registry(p, rep):
    if _del_value(p.root, p.key(RUN), "Malryx"):
        rep.ok("démarrage automatique de Malryx")
    _del_value(p.root, p.key(APPROVED + r"\Run"), "Malryx")
    for k in OWN_KEYS:
        if _del_tree(p.root, p.key(k)):
            rep.ok(f"registre : {k}")


def clean_files(p, rep):
    from .ransomware import CANARY_NAMES
    from .winsys import user_dirs
    for d in user_dirs(home=p.home, root=p.root, prefix=p.prefix):       # y compris un Bureau déplacé dans OneDrive
        for f in [d / n for n in CANARY_NAMES] + list(d.glob("Malryx-diagnostic-*.txt")):
            _delete(f, rep)
    for pattern in ("malryx_*", "am_android_*"):
        for f in p.temp.glob(pattern):
            _delete(f, rep)


def clam_fallback_dirs():
    """Dossiers de ClamAV hors du profil (noms d'utilisateur accentués, voir paths.clam_home)."""
    roots = [Path(os.environ.get("ProgramData") or r"C:\ProgramData") / APP_NAME,
             Path((os.environ.get("SystemDrive") or "C:") + "\\") / "MalryxData"]
    return roots, [d for r in roots if r.is_dir() for d in r.iterdir() if re.fullmatch(r"u[0-9a-f]{10}", d.name)]


def clean_shared(rep, admin):
    import winreg
    roots, dirs = clam_fallback_dirs()
    for d in dirs:
        _delete(d, rep)
    v1 = any(_get(winreg.HKEY_LOCAL_MACHINE, k, "UninstallString") for k in
             (V1_UNINSTALL, V1_UNINSTALL.replace("SOFTWARE\\", "SOFTWARE\\WOW6432Node\\", 1)))
    for r in roots:
        if r.is_dir() and (not any(r.iterdir()) or admin and not v1):   # Malryx 1.x encore installé : ses bases y sont
            _delete(r, rep)


# ---------------------------------------------------------------------------- déroulement
def cleanup(install_dir=None):
    from .winsys import is_admin
    rep, admin = Report(), is_admin()
    me = current_profile()

    def user(p):
        # l'ordre compte : ce qui est rendu à Windows est lu dans les données, supprimées en dernier
        if p.root is not None:
            rep.step("démarrage", restore_startup, p, rep)
            rep.step("confidentialité", restore_privacy, p, rep)
            rep.step("registre", clean_registry, p, rep)
        rep.step("fichiers", clean_files, p, rep)
        rep.step("données", _delete, p.data, rep)

    dirs = [me.data]
    if IS_WIN:
        dirs += clam_fallback_dirs()[1]
        if admin:
            import winreg
            for sid in _subkeys(winreg.HKEY_LOCAL_MACHINE, PROFILES):
                home = _get(winreg.HKEY_LOCAL_MACHINE, PROFILES + "\\" + sid, "ProfileImagePath")
                if home:
                    dirs.append(Path(os.path.expandvars(home)) / "AppData" / "Local" / APP_NAME)
    rep.step("arrêt de Malryx", stop_app, rep, install_dir, dirs)
    rep.step("fichier hosts", clean_hosts, rep)
    if IS_WIN and admin:
        rep.step("pilote noyau", remove_driver, rep)
        rep.step("autres comptes", other_profiles, rep, user)
    user(me)
    if IS_WIN:
        rep.step("dossiers partagés", clean_shared, rep, admin)
        _delete(me.temp / "malryx_driver_test.cer", rep)
    return rep


def main(argv):
    ask = "--yes" not in argv
    if ask and IS_WIN:
        import ctypes
        if ctypes.windll.user32.MessageBoxW(
                None, "Supprimer toutes les données de Malryx sur ce PC ?\n\nRéglages, historique, signatures et fichiers en "
                      "quarantaine seront supprimés DÉFINITIVEMENT.", "Malryx – Suppression complète", 0x4 | 0x30 | 0x100) != 6:
            return 3
    frozen = getattr(sys, "frozen", False)
    rep = cleanup(Path(sys.executable).parent if frozen else None)
    if "--report" in argv:
        Path(argv[argv.index("--report") + 1]).write_text(json.dumps(rep.as_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    if ask and IS_WIN:
        import ctypes
        text = "Toutes les données de Malryx ont été supprimées."
        if rep.reboot:
            text += "\nRedémarrez le PC pour terminer."
        if rep.errors:
            text = ("Suppression incomplète. Relancez cette commande en administrateur.\n\n" + "\n".join(rep.errors[:8]))
        ctypes.windll.user32.MessageBoxW(None, text, "Malryx – Suppression complète", 0x30 if rep.errors else 0x40)
    return 1 if rep.errors else 2 if rep.reboot else 0

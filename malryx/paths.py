"""Chemins : ressources embarquées dans l'exe (PyInstaller) et dossier de données utilisateur."""
import os
import shutil
import sys
from pathlib import Path

APP_NAME = "Malryx"


class Stopped(BaseException):
    """L'utilisateur a annulé, ou Malryx se ferme. Pas une Exception : aucune étape ne doit la prendre pour une panne et continuer."""


def _read_version():
    """Source unique : le fichier VERSION à la racine (embarqué dans l'exe)."""
    import sys as _s
    base = Path(getattr(_s, "_MEIPASS", Path(__file__).resolve().parent.parent))
    try:
        return (base / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "0.0.0"


VERSION = _read_version()
IS_WIN = sys.platform == "win32"
FROZEN = getattr(sys, "frozen", False)


def resource(*parts):
    """Fichier embarqué (dans l'exe) ou dans le dossier source en développement."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base.joinpath(*parts)


def data_dir(*parts):
    root = Path(os.environ.get("LOCALAPPDATA", Path.home())) if IS_WIN else Path.home() / ".local" / "share"
    d = root / APP_NAME
    d.mkdir(parents=True, exist_ok=True)
    p = d.joinpath(*parts)
    if not parts or not p.suffix:
        p.mkdir(parents=True, exist_ok=True)
    return p


def short_path(p):
    """Nom court 8.3 de Windows (C:\\Users\\HLNE~1\\…) : souvent en ASCII même si le nom d'utilisateur a des accents."""
    if not IS_WIN:
        return str(p)
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        n = ctypes.windll.kernel32.GetShortPathNameW(str(p), buf, 1024)
        return buf.value if 0 < n < 1024 else str(p)
    except Exception:
        return str(p)


def _writable(d):
    try:
        d = Path(d)
        d.mkdir(parents=True, exist_ok=True)
        t = d / f".malryx-test-{os.getpid()}"
        t.write_bytes(b"ok")
        t.unlink()
        return True
    except OSError:
        return False


def _current_sid():
    import re
    import subprocess
    try:
        out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], stdin=subprocess.DEVNULL, capture_output=True,
                             timeout=20, creationflags=0x08000000).stdout.decode("ascii", "replace")
        m = re.search(r"S-1-[0-9-]+", out)
        return m.group(0) if m else None
    except Exception:
        return None


def _restrict_to_user(d):
    """Dossier partagé (C:\\ProgramData) : seul l'utilisateur, SYSTEM et les administrateurs y ont accès,
    pour qu'aucun autre compte ne puisse déposer une DLL à côté de clamd.exe."""
    import subprocess
    sid = _current_sid()
    if not sid:
        return False
    try:
        r = subprocess.run(["icacls", str(d), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F",
                            "*S-1-5-32-544:(OI)(CI)F"], stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                           creationflags=0x08000000)
        return r.returncode == 0
    except Exception:
        return False


_CLAM_HOME = None


def clam_home():
    """Dossier de ClamAV (moteur, bases, configuration, journal), garanti en ASCII pur.

    clamd.exe et freshclam.exe lisent leurs chemins avec l'API Windows « ANSI » : avec un nom d'utilisateur
    accentué ou dans un autre alphabet (C:\\Users\\Hélène, C:\\Users\\Тест), ils ne trouvent ni leur configuration
    ni leurs bases et ClamAV ne démarre jamais. Ordre : %LOCALAPPDATA%\\Malryx (cas normal) → son nom court 8.3
    → C:\\ProgramData\\Malryx\\<utilisateur> (accès réservé à l'utilisateur) → C:\\MalryxData\\<utilisateur>."""
    global _CLAM_HOME
    if _CLAM_HOME is not None:
        return _CLAM_HOME
    base = data_dir()
    if str(base).isascii() or not IS_WIN:
        _CLAM_HOME = base
        return base
    short = Path(short_path(base))
    if str(short).isascii() and _writable(short):
        _CLAM_HOME = short
        return short
    import hashlib
    who = (os.environ.get("USERDOMAIN", "") + "\\" + os.environ.get("USERNAME", "") + "\\" + str(base)).lower()
    tag = "u" + hashlib.sha256(who.encode("utf-8")).hexdigest()[:10]
    for root in (Path(os.environ.get("ProgramData") or r"C:\ProgramData") / APP_NAME,
                 Path((os.environ.get("SystemDrive") or "C:") + "\\") / "MalryxData"):
        cand = root / tag
        if str(cand).isascii():
            fresh = not cand.exists()
            if _writable(cand):
                if fresh:
                    _restrict_to_user(cand)
                _CLAM_HOME = cand
                return cand
    _CLAM_HOME = base   # dernier recours : clamd essaiera quand même (cause expliquée en cas d'échec)
    return base


def clam_dir(*parts):
    """Comme data_dir(), mais dans le dossier ASCII de ClamAV."""
    p = clam_home().joinpath(*parts)
    if not parts or not p.suffix:
        p.mkdir(parents=True, exist_ok=True)
    return p


def _copy_tree_if_new(src, dst, stamp):
    """Copie un dossier embarqué vers AppData une seule fois par version."""
    src, dst = Path(src), Path(dst)
    if not src.exists():
        return False
    marker = dst / ".version"
    if marker.exists() and marker.read_text() == stamp:
        return True
    dst.mkdir(parents=True, exist_ok=True)
    complete = True
    for f in src.rglob("*"):
        if f.is_file():
            target = dst / f.relative_to(src)
            target.parent.mkdir(parents=True, exist_ok=True)
            complete &= _copy(f, target)   # binaire en cours d'utilisation : nouvel essai au prochain démarrage
    if complete:          # sinon pas de marqueur : jamais de mélange durable entre deux versions des DLL
        marker.write_text(stamp)
    return complete


def _copy(src, dst):
    """Copie atomique (fichier temporaire puis remplacement) ; un fichier verrouillé est ignoré, pas fatal."""
    dst = Path(dst)
    tmp = dst.with_name(dst.name + ".malryx-new")
    try:
        shutil.copy2(src, tmp)
        os.replace(tmp, dst)
        return True
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        return False


def _cvd_version(p):
    try:
        with open(p, "rb") as f:
            return int(f.read(512).decode("ascii", "ignore").split(":")[2])
    except (OSError, ValueError, IndexError):
        return 0


def manifest_date(d):
    import json
    try:
        return json.loads((Path(d) / "manifest.json").read_text(encoding="utf-8")).get("generated", "")
    except (OSError, ValueError):
        return ""


def install_vendor(progress=lambda m: None):
    """Installe dans %LOCALAPPDATA%\\Malryx tout ce qui est embarqué dans l'exe : binaires (adb, clamd) et
    signatures (ClamAV, base de hashes, YARA, liste Web). Rien n'est téléchargé.
    Les signatures embarquées ne remplacent les signatures installées que si elles sont PLUS RÉCENTES
    (un pack importé par clé USB n'est jamais écrasé par l'exe d'origine)."""
    _copy_tree_if_new(resource("vendor", "adb"), data_dir("bin", "adb"), VERSION)
    if resource("vendor", "clamav").exists():
        _copy_tree_if_new(resource("vendor", "clamav"), clam_dir("bin", "clamav"), VERSION)
    _forget_old_clam_location(progress)
    db, emb_db = clam_dir("clamav-db"), resource("vendor", "clamav-db")
    if emb_db.exists():
        for f in emb_db.glob("*.cvd"):
            stem = f.stem
            cur = max(_cvd_version(db / f"{stem}.cvd"), _cvd_version(db / f"{stem}.cld"))
            if _cvd_version(f) > cur:
                progress(f"Installation des signatures ClamAV ({f.name})…")
                if _copy(f, db / f.name):
                    try:
                        (db / f"{stem}.cld").unlink(missing_ok=True)
                    except OSError:
                        pass
                else:
                    progress(f"{f.name} verrouillé : nouvelle tentative au prochain démarrage")
    emb_sig, sig = resource("signatures"), data_dir("signatures")
    if emb_sig.exists() and manifest_date(emb_sig) > manifest_date(sig):
        progress("Installation de la base de signatures Malryx…")
        failed = 0
        for f in emb_sig.rglob("*"):
            if f.is_file() and f.name != "manifest.json":
                target = sig / f.relative_to(emb_sig)
                target.parent.mkdir(parents=True, exist_ok=True)
                failed += not _copy(f, target)
        if not failed:   # le manifeste en dernier : s'il manque un fichier, on recommencera au prochain démarrage
            keep_only(sig / "yara", {sig / f.relative_to(emb_sig) for f in (emb_sig / "yara").rglob("*")})
            _copy(emb_sig / "manifest.json", sig / "manifest.json")


def keep_only(folder, keep):
    """Supprime de `folder` les règles qui ne font plus partie de la version installée (chargées, elles comptaient double)."""
    for p in sorted(Path(folder).rglob("*"), reverse=True) if keep else ():
        if p not in keep:
            try:
                p.rmdir() if p.is_dir() else p.unlink()
            except OSError:         # dossier encore utile, fichier ouvert : sans gravité
                pass


def _forget_old_clam_location(progress=lambda m: None):
    """Nom d'utilisateur non ASCII : ClamAV vit désormais ailleurs ; l'ancienne copie (inutilisable) est supprimée."""
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / APP_NAME if IS_WIN else data_dir()
    old_db, old_bin = base / "clamav-db", base / "bin" / "clamav"
    home = clam_home()
    try:
        if not old_db.exists() or os.path.samefile(home, base):
            return
    except OSError:
        return
    progress("ClamAV déplacé vers un dossier compatible (nom d'utilisateur avec accents)")
    for d in (old_db, old_bin):
        shutil.rmtree(d, ignore_errors=True)


def restore_embedded_clamav_db(db_dir=None, log=lambda m: None):
    """Réinstalle les bases ClamAV d'origine (celles embarquées dans l'application) à la place des bases
    présentes, quand celles-ci empêchent clamd de démarrer. Retourne True si la réinstallation est complète."""
    from .clamav import check_cvd
    emb = resource("vendor", "clamav-db")
    files = [f for f in sorted(emb.glob("*.cvd")) if not check_cvd(f)] if emb.exists() else []
    if not files:
        log("[ClamAV] aucune base d'origine intacte dans l'application : réinstallez Malryx")
        return False
    db = Path(db_dir) if db_dir else clam_dir("clamav-db")
    for f in list(db.glob("*.c[vl]d")) + list(db.glob("*.malryx-new")):
        try:
            f.unlink()
        except OSError:
            pass
    ok = all(_copy(f, db / f.name) for f in files)
    log("[ClamAV] bases d'origine réinstallées depuis l'application" if ok else
        "[ClamAV] réinstallation des bases d'origine incomplète (fichier verrouillé ?)")
    return ok


def _norm(p):
    try:
        return os.path.normcase(os.path.realpath(str(p)))
    except (OSError, ValueError):
        return os.path.normcase(str(p))


_OWN = None


def in_own_dir(path):
    """Vrai pour les dossiers de Malryx lui-même (données, ClamAV, fichiers du programme) : la quarantaine et les
    signatures y déclencheraient de fausses alertes. Comparaison sur les vrais dossiers : un dossier quelconque nommé
    « malryx » n'est pas épargné."""
    global _OWN
    if _OWN is None:
        dirs = {_norm(data_dir()), _norm(clam_home()), os.path.normcase(str(data_dir())), os.path.normcase(str(clam_home()))}
        if FROZEN:
            dirs |= {_norm(resource()), os.path.normcase(str(resource()))}
        else:
            dirs |= {_norm(resource(d)) for d in ("signatures", "vendor", "rules")}
        _OWN = frozenset(dirs), tuple(d + os.sep for d in dirs)
    p = os.path.normcase(str(path))
    return p in _OWN[0] or p.startswith(_OWN[1])


def is_own_executable(path):
    """Vrai si `path` est un programme de Malryx (lui-même, clamd, freshclam, adb).
    Comparaison sur le chemin COMPLET : un malware nommé « clamd.exe » ailleurs sur le disque n'est pas épargné."""
    if not path:
        return False
    ext = ".exe" if IS_WIN else ""
    own = [Path(sys.executable)] if FROZEN else []
    for sub, names in (("clamav", ("clamd", "freshclam")), ("adb", ("adb",))):
        for home in {clam_home(), data_dir()}:
            own += [home / "bin" / sub / (n + ext) for n in names]
        own += [resource("vendor", sub) / (n + ext) for n in names]
    return _norm(path) in {_norm(o) for o in own}


def find_tool(name, sub):
    """Cherche d'abord la version embarquée, puis le PATH."""
    exe = name + (".exe" if IS_WIN else "")
    home = clam_dir("bin", sub) if sub == "clamav" else data_dir("bin", sub)
    for cand in (home / exe, resource("vendor", sub) / exe):
        if cand.exists():
            return str(cand)
    return shutil.which(name)

"""Droits administrateur à la demande : seule l'action bloquée est exécutée en administrateur, pas toute l'application.

Malryx tourne en utilisateur standard. Quand Windows refuse une suppression (Program Files, dossiers système, fichiers
d'un autre compte), run() relance Malryx.exe avec « --elevated <travail> <empreinte> » : Windows affiche sa demande
d'autorisation, le processus élevé fait uniquement ce travail, puis se termine.

Sécurité : le fichier de travail est dans un dossier modifiable par l'utilisateur. Son SHA-256 est donc passé sur la
ligne de commande validée par l'utilisateur : un malware qui le modifierait après coup est refusé. Le processus élevé
n'écrit aucun fichier de résultat : l'appelant vérifie lui-même ce qui a disparu.
"""
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

from .paths import FROZEN, IS_WIN, data_dir

FREED = 0x10000000          # code de sortie de « clean » : FREED + mégaoctets libérés
ERROR_CANCELLED = 1223


class Cancelled(Exception):
    """L'utilisateur a refusé la demande d'autorisation de Windows."""


def available():
    """Une élévation est-elle possible et utile ?"""
    from .winsys import is_admin
    return IS_WIN and not is_admin()


def _denied(path):
    """Windows refuse-t-il le droit de supprimer ce fichier ? (à distinguer d'un fichier simplement ouvert)"""
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                              wintypes.DWORD, wintypes.HANDLE]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k.CreateFileW(str(path), 0x10000, 7, None, 3, 0x02200000, None)     # DELETE, tous partages, lien non suivi
    if h == wintypes.HANDLE(-1).value:
        return ctypes.get_last_error() == 5
    k.CloseHandle(h)
    return False


def needs_admin(path, limit=500):
    """À appeler APRÈS un échec : le problème vient-il des droits ? Un dossier compte si un de ses éléments est refusé."""
    if not IS_WIN or not os.path.lexists(path):
        return False
    if _denied(path):
        return True
    n = 0
    for dirpath, dirs, files in os.walk(path):
        for name in dirs + files:
            n += 1
            if n > limit:
                return False
            if _denied(os.path.join(dirpath, name)):
                return True
    return False


def run(op, **data):
    """Exécute `op` en administrateur et attend la fin. Renvoie le code de sortie ; lève Cancelled si refusé.
    Bloquant : à appeler depuis un fil secondaire (FuncWorker / TaskWorker)."""
    raw = json.dumps({"op": op, **data}).encode("ascii")       # Windows accepte des noms de fichiers impossibles à écrire en UTF-8
    job = data_dir("elevation") / f"{secrets.token_hex(8)}.json"
    job.write_bytes(raw)
    args = f'--elevated "{job}" {hashlib.sha256(raw).hexdigest()}'
    exe = sys.executable
    if not FROZEN:
        w = Path(exe).with_name("pythonw.exe")
        exe = str(w if w.exists() else exe)
        args = f'"{Path(__file__).resolve().parent.parent / "main.py"}" {args}'
    try:
        return _shell_runas(exe, args)
    finally:
        job.unlink(missing_ok=True)


def _shell_runas(exe, args):
    import ctypes
    from ctypes import wintypes

    class INFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR),
                    ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                    ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
                    ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                    ("hIcon", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]
    shell, k = ctypes.WinDLL("shell32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    # fenêtre de Malryx au premier plan : la demande de Windows s'affiche devant, pas réduite dans la barre des tâches
    user = ctypes.WinDLL("user32")
    user.GetForegroundWindow.restype = wintypes.HWND
    user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    hwnd, pid = user.GetForegroundWindow(), wintypes.DWORD()
    user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    ctypes.WinDLL("ole32").CoInitializeEx(None, 0x2 | 0x4)
    i = INFO(cbSize=ctypes.sizeof(INFO), fMask=0x40 | 0x100, hwnd=hwnd if pid.value == os.getpid() else None,
             lpVerb="runas", lpFile=exe, lpParameters=args, nShow=0)
    if not shell.ShellExecuteExW(ctypes.byref(i)):
        err = ctypes.get_last_error()
        if err == ERROR_CANCELLED:
            raise Cancelled()
        raise OSError(f"Windows n'a pas pu lancer l'action en administrateur (erreur {err})")
    k.WaitForSingleObject(i.hProcess, 0xFFFFFFFF)
    code = wintypes.DWORD()
    k.GetExitCodeProcess(i.hProcess, ctypes.byref(code))
    k.CloseHandle(i.hProcess)
    return code.value


# ---------------------------------------------------------------------------- côté administrateur
def forbidden(path):
    """Dossiers vitaux qu'une action élevée ne touche jamais, même si on le lui demande."""
    p = os.path.normcase(os.path.realpath(path)).rstrip("\\/")
    env = os.environ.get
    win = os.path.normcase(env("SystemRoot", r"C:\Windows"))
    exact = {os.path.normcase(x).rstrip("\\/") for x in
             (env("ProgramFiles", ""), env("ProgramFiles(x86)", ""), env("ProgramW6432", ""), env("ProgramData", ""), env("PUBLIC", ""),
              str(Path.home()), str(Path.home().parent), env("APPDATA", ""), env("LOCALAPPDATA", "")) if x}
    return len(p) <= 3 or p == win or p.startswith(win + os.sep) or p in exact


def _place(src, dst, sha):
    """Remet un fichier restauré à sa place, après contrôle de son contenu."""
    dst = Path(dst)
    from .quarantine import is_protected
    if dst.exists() or is_protected(dst):
        raise PermissionError(str(dst))
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".malryx-tmp")
    try:
        h = hashlib.sha256()
        with open(src, "rb") as fi, open(tmp, "xb") as fo:
            for c in iter(lambda: fi.read(1 << 20), b""):
                h.update(c); fo.write(c)
        if h.hexdigest() != sha:
            raise ValueError("contenu modifié")
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)


def perform(job):
    op = job["op"]
    if op == "threats":             # fin d'une mise en quarantaine (la copie chiffrée existe déjà) + registre machine
        from . import quarantine, treat, winsys
        # le registre est relu ici : seule une anomalie que Malryx constate lui-même est corrigée
        for f in winsys.registry_findings() if job["registry"] else []:
            if f["hive"] == "HKLM" and any(treat.same_finding(f, x) for x in job["registry"]):
                try:
                    winsys.fix_registry(f)
                except OSError:
                    continue
        for p in job["paths"]:
            if os.path.isfile(p) and not quarantine.is_protected(p):
                try:
                    winsys.kill_process(p)
                except Exception:           # l'arrêt a échoué : on tente quand même, et le reste du lot continue
                    pass
                try:
                    quarantine._remove(p)
                except OSError:
                    continue
    elif op == "recycle":
        from . import diskspace
        diskspace.recycle([p for p in job["paths"] if not forbidden(p)])
    elif op == "shred":
        from . import privacy
        privacy.shred([p for p in job["paths"] if not forbidden(p)], int(job.get("passes", 1)))
    elif op == "clean":
        from . import cleaner
        freed = cleaner.clean([n for n in job["names"] if cleaner.wants_admin(n)])
        return FREED + min(int(freed / 1e6), 0xFFFFFF)
    elif op == "place":
        for f in job["files"]:
            try:
                _place(f["src"], f["dst"], f["sha256"])
            except (OSError, ValueError):
                continue
    elif op == "tweaks":
        from . import privacy
        privacy.put_tweaks(job["values"])
    elif op == "web":
        from . import webprotect
        webprotect.write_hosts(job["domains"])
    else:
        return 2
    return 0


def main(argv):
    try:
        i = argv.index("--elevated")
        raw = Path(argv[i + 1]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != argv[i + 2]:
            return 2
        return perform(json.loads(raw.decode("utf-8")))
    except Exception:
        return 1

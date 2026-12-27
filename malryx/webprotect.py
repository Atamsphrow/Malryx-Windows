"""Protection Web : bloque les domaines de distribution de malwares / hameçonnage via le fichier hosts.

La liste provient d'URLhaus (abuse.ch). abuse.ch a retiré son fichier hosts public (HTTP 410) : Malryx utilise
celui du projet urlhaus-filter (CC0/MIT), refait deux fois par jour et débarrassé des grands sites légitimes.
Une liste est embarquée dans l'application et peut être mise à jour depuis la page Protection.
Modifier le fichier hosts nécessite les droits administrateur : switch() les demande pour cette seule action.
"""
import os
import re
import stat
import subprocess
from pathlib import Path

from .paths import IS_WIN, data_dir, manifest_date, resource

HOSTS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts" if IS_WIN else Path("/etc/hosts")
BEGIN, END = "# >>> Malryx Protection Web >>>", "# <<< Malryx Protection Web <<<"
# même liste à plusieurs adresses : la première qui répond avec un contenu valide est utilisée
SOURCES = [
    "https://raw.githubusercontent.com/curbengh/urlhaus-filter/gh-pages/urlhaus-filter-hosts.txt",
    "https://raw.githubusercontent.com/curbengh/malware-filter/gh-pages/urlhaus-filter-hosts.txt",
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
]
DATED = "# liste du "           # première ligne de la liste livrée (écrite par tools/build_signatures.py)
MIN_DOMAINS = 50   # en dessous, la réponse n'est pas une vraie liste (page d'erreur, fichier vide…)
NAME = r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})"
NAME_RE = re.compile(NAME, re.I)
DOMAIN_RE = re.compile(r"(?:0\.0\.0\.0|127\.0\.0\.1)\s+(\S+)")


def user_list():
    return data_dir("blocage_personnalise.txt")


def allowed_list():
    """Sites de la liste que l'utilisateur a débloqués."""
    return data_dir("sites_debloques.txt")


def cached_list():
    return data_dir("liste_web.txt")


def _parse(text):
    out = set()
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        m = DOMAIN_RE.fullmatch(line)
        name = m.group(1) if m else line
        if NAME_RE.fullmatch(name):
            out.add(name.lower())
    return out - {"localhost.localdomain"}


def _date(path, folder):
    """Date d'une liste : sa première ligne, sinon celle des signatures du même dossier."""
    with open(path, encoding="utf-8", errors="ignore") as f:
        first = f.readline(200)
    return (first[len(DATED):] if first.startswith(DATED) else manifest_date(folder)).strip()[:16]


def _main_list():
    """La plus récente des trois listes : téléchargée, reçue avec les signatures, livrée avec l'application."""
    from datetime import datetime, timezone
    lists = []
    for p, folder in ((resource("vendor", "blocklist", "hosts.txt"), resource("signatures")),
                      (data_dir("signatures") / "web-blocklist.txt", data_dir("signatures"))):
        try:
            lists.append((_date(p, folder), Path(p)))
        except OSError:                 # liste absente ou illisible
            pass
    if cached_list().exists():
        lists.append((f"{datetime.fromtimestamp(cached_list().stat().st_mtime, timezone.utc):%Y-%m-%dT%H:%M}", cached_list()))
    return max(lists, key=lambda x: x[0])[1] if lists else None


_read = {}


def _load(path):
    """Domaines d'un fichier, relus seulement s'il a changé."""
    try:
        st = os.stat(path)
    except (OSError, TypeError):
        return frozenset()
    key = (st.st_size, st.st_mtime_ns)
    if _read.get(str(path), (None,))[0] != key:
        _read[str(path)] = key, frozenset(_parse(Path(path).read_text(encoding="utf-8", errors="ignore")))
    return _read[str(path)][1]


def domains():
    return (_load(_main_list()) | _load(user_list())) - _load(allowed_list())


def custom():
    """Sites bloqués par l'utilisateur."""
    return sorted(_load(user_list()))


def embedded_count():
    """Nombre de domaines de la liste livrée avec l'application (0 si elle manque)."""
    return len(_load(resource("vendor", "blocklist", "hosts.txt")))


def fetch_list():
    """Domaines de la première source qui répond correctement. RuntimeError si aucune ne convient."""
    from . import netfetch
    errors = []
    for url in SOURCES:
        host = url.split("/")[2]
        try:
            with netfetch.open_url(url, timeout=30) as r:
                found = _parse(r.read().decode("utf-8", "ignore"))
        except netfetch.OfflineError:
            raise
        except Exception as e:
            errors.append(f"{host} : {e}")
            continue
        if len(found) >= MIN_DOMAINS:
            return found
        errors.append(f"{host} : contenu invalide")
    raise RuntimeError("aucune source n'a répondu correctement.\n" + "\n".join(errors))


def update_list():
    found = fetch_list()
    tmp = Path(str(cached_list()) + ".new")
    tmp.write_text("\n".join(sorted(found)), encoding="utf-8")
    os.replace(tmp, cached_list())   # l'ancienne liste reste intacte si l'écriture échoue
    return len(found)


# ---------------------------------------------------------------------------- fichier hosts
def _hosts():
    """Texte du fichier hosts ; les octets qui ne sont pas de l'UTF-8 (commentaires accentués) sont conservés tels quels."""
    try:
        return HOSTS.read_bytes().decode("utf-8", "surrogateescape")
    except FileNotFoundError:
        return ""


_state = (None, False)


def is_enabled():
    """Relu seulement si le fichier a changé : l'état est affiché toutes les 3 secondes."""
    global _state
    try:
        st = os.stat(HOSTS)
        if _state[0] != (st.st_size, st.st_mtime_ns):
            _state = (st.st_size, st.st_mtime_ns), BEGIN in _hosts()
        return _state[1]
    except OSError:
        return False


def _split(text):
    """(texte de l'utilisateur, domaines bloqués par Malryx). Si la fin du bloc manque (fichier coupé), seules les lignes
    écrites par Malryx sont retirées."""
    mine, own, inside = [], set(), False
    lines = text.splitlines(keepends=True)
    closed = any(line.strip() == END for line in lines)
    for line in lines:
        t = line.strip()
        if t == BEGIN:
            inside = True
        elif inside and t == END:
            inside = False
        elif inside and (closed or t.startswith("0.0.0.0 ") or re.fullmatch(r"# \d+ domaines malveillants bloqués", t)):
            own.update(t.split()[1:] if t.startswith("0.0.0.0 ") else ())
        else:
            mine.append(line)
    return "".join(mine), own


def outdated():
    return _split(_hosts())[1] != domains()


def write_hosts(names):
    """Écrit le bloc Malryx avec ces domaines, ou le retire (None). Lève PermissionError sans droits administrateur."""
    text = _split(_hosts())[0].rstrip() + "\r\n"
    if names is not None:
        names = sorted({n for n in names if NAME_RE.fullmatch(n)})
        text += "\r\n" + "\r\n".join([BEGIN, f"# {len(names)} domaines malveillants bloqués", *(f"0.0.0.0 {n}" for n in names), END]) + "\r\n"
    data = text.encode("utf-8", "surrogateescape")
    if not IS_WIN:
        data = data.replace(b"\r\n", b"\n")
    tmp = HOSTS.with_name("hosts.malryx")
    tmp.write_bytes(data)                   # d'abord à côté : disque plein ou coupure, le fichier de Windows reste intact
    try:
        if HOSTS.exists() and not HOSTS.stat().st_mode & stat.S_IWRITE:     # « lecture seule » : même l'administrateur serait refusé
            os.chmod(HOSTS, stat.S_IWRITE | stat.S_IREAD)
        try:
            os.replace(tmp, HOSTS)
        except OSError:                     # ouvert par un autre programme : écrit sur place
            HOSTS.write_bytes(data)
    finally:
        tmp.unlink(missing_ok=True)
    if IS_WIN:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, stdin=subprocess.DEVNULL, creationflags=0x08000000)


def apply(enable=True):
    """Active ou retire la protection. Renvoie le nombre de domaines bloqués."""
    names = domains() if enable else None
    write_hosts(names)
    return len(names or ())


def switch(enable=True, progress=lambda m: None):
    """Comme apply(), avec téléchargement de la liste si elle manque et demande d'autorisation à Windows si nécessaire :
    une seule question, sans relancer Malryx. Lève elevate.Cancelled si l'utilisateur refuse."""
    from . import elevate
    if enable and not domains():
        progress("Téléchargement de la liste des sites malveillants…")
        update_list()
    try:
        return apply(enable)
    except PermissionError:
        if not elevate.available():
            raise
    progress("Autorisation administrateur demandée par Windows…")
    names = sorted(domains()) if enable else None
    elevate.run("web", domains=names)
    if is_enabled() != enable or enable and outdated():
        raise OSError("Windows ou un autre antivirus protège ce fichier")
    return len(names or ())


def foreign_entries():
    """Entrées du fichier hosts qui ne viennent pas de Malryx (souvent ajoutées par des malwares)."""
    try:
        text = _split(_hosts())[0]
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        line = line.split("#")[0].strip().lstrip("\ufeff")
        if line and not re.search(r"\blocalhost\b", line):
            out.append(line)
    return out


def site(text):
    """Domaine contenu dans une saisie (une adresse complète est acceptée). ValueError si elle n'en contient pas."""
    name = re.sub(r"^[a-z]+://", "", text.strip().lower()).split("/")[0].split("@")[-1].split(":")[0]
    try:
        name = name.encode("idna").decode("ascii")      # « café.example » → « xn--caf-dma.example »
    except UnicodeError:
        pass
    if not NAME_RE.fullmatch(name):
        raise ValueError("Cette adresse n'est pas valable. Exemple : site-dangereux.com")
    return name


def _write(path, names):
    path.write_text("".join(f"{n}\n" for n in sorted(names)), encoding="utf-8")


def add_custom(text):
    """Bloque un site. Renvoie le domaine retenu."""
    name = site(text)
    _write(user_list(), _load(user_list()) | {name})
    if name in _load(allowed_list()):
        _write(allowed_list(), _load(allowed_list()) - {name})
    return name


def unblock(text):
    """Débloque un site, ajouté par l'utilisateur ou présent dans la liste. Renvoie le domaine retenu."""
    name = site(text)
    if name not in domains():
        raise ValueError(f"{name} n'est pas bloqué par Malryx.")
    _write(user_list(), _load(user_list()) - {name})
    if name in domains():
        _write(allowed_list(), _load(allowed_list()) | {name})
    return name

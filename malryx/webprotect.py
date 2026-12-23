"""Protection Web : bloque les domaines de distribution de malwares / hameçonnage via le fichier hosts.

La liste provient d'URLhaus (abuse.ch). abuse.ch a retiré son fichier hosts public (HTTP 410) : Malryx utilise
celui du projet urlhaus-filter (CC0/MIT), refait deux fois par jour et débarrassé des grands sites légitimes.
Une liste est embarquée dans l'application et peut être mise à jour depuis la page Protection.
Modifier le fichier hosts nécessite les droits administrateur.
"""
import os
import re
import subprocess
import urllib.request
from pathlib import Path

from .paths import IS_WIN, data_dir, resource

HOSTS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts" if IS_WIN else Path("/etc/hosts")
BEGIN, END = "# >>> Malryx Protection Web >>>", "# <<< Malryx Protection Web <<<"
# même liste à plusieurs adresses : la première qui répond avec un contenu valide est utilisée
SOURCES = [
    "https://raw.githubusercontent.com/curbengh/urlhaus-filter/gh-pages/urlhaus-filter-hosts.txt",
    "https://raw.githubusercontent.com/curbengh/malware-filter/gh-pages/urlhaus-filter-hosts.txt",
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
]
MIN_DOMAINS = 50   # en dessous, la réponse n'est pas une vraie liste (page d'erreur, fichier vide…)
DOMAIN_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9.-]+\.[a-z]{2,})\s*$", re.I)


def user_list():
    return data_dir("blocage_personnalise.txt")


def cached_list():
    return data_dir("liste_web.txt")


def _parse(text):
    out = set()
    for line in text.splitlines():
        line = line.strip()
        m = DOMAIN_RE.match(line)
        if m:
            out.add(m.group(1).lower())
        elif re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", line, re.I):
            out.add(line.lower())
    out.discard("localhost")
    return out


def domains():
    candidates = [cached_list(), data_dir("signatures") / "web-blocklist.txt", resource("vendor", "blocklist", "hosts.txt")]
    src = next((c for c in candidates if Path(c).exists()), candidates[-1])
    d = _parse(Path(src).read_text(encoding="utf-8", errors="ignore")) if Path(src).exists() else set()
    if user_list().exists():
        d |= _parse(user_list().read_text(encoding="utf-8", errors="ignore"))
    return d


def embedded_count():
    """Nombre de domaines de la liste livrée avec l'application (0 si elle manque)."""
    p = Path(resource("vendor", "blocklist", "hosts.txt"))
    return len(_parse(p.read_text(encoding="utf-8", errors="ignore"))) if p.exists() else 0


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


def is_enabled():
    try:
        return BEGIN in HOSTS.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def _strip(text):
    return re.sub(re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", "", text, flags=re.S)


def apply(enable=True):
    """Écrit (ou retire) le bloc Malryx dans le fichier hosts. Lève PermissionError sans droits admin."""
    current = HOSTS.read_text(encoding="utf-8", errors="ignore") if HOSTS.exists() else ""
    base = _strip(current).rstrip() + "\n"
    if enable:
        ds = sorted(domains())
        block = [BEGIN, f"# {len(ds)} domaines malveillants bloqués"] + [f"0.0.0.0 {d}" for d in ds] + [END]
        base += "\n" + "\n".join(block) + "\n"
    HOSTS.write_text(base, encoding="utf-8")
    if IS_WIN:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, stdin=subprocess.DEVNULL, creationflags=0x08000000)
    return len(domains()) if enable else 0


def foreign_entries():
    """Entrées du fichier hosts qui ne viennent pas de Malryx (souvent ajoutées par des malwares)."""
    try:
        text = _strip(HOSTS.read_text(encoding="utf-8", errors="ignore"))
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if line and not re.search(r"\blocalhost\b", line):
            out.append(line)
    return out


def add_custom(domain):
    domain = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        raise ValueError("domaine invalide")
    with open(user_list(), "a", encoding="utf-8") as f:
        f.write(domain + "\n")
    return domain

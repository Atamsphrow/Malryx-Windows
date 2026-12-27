"""Nouvelle version de Malryx : cherchée une fois par jour, seulement si une connexion est autorisée.

Rien n'est téléchargé ni installé tout seul : un bouton ouvre la page officielle de téléchargement.
"""
import re
from datetime import datetime, timedelta

from . import netfetch
from .paths import VERSION
from .settings import when

REPO = "Atamsphrow/Malryx-Windows"


def number(text):
    """« v3.0.6 » → (3, 0, 6) ; None pour une autre étiquette (« signatures »…)."""
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(map(int, m.groups())) if m else None


def page(version):
    return f"https://github.com/{REPO}/releases/tag/v{version}"


def newer(settings):
    """Version plus récente déjà repérée (« 3.0.7 »), ou None."""
    v = settings["app_update"].get("version")
    return v if number(v) and number(v) > (number(VERSION) or (0, 0, 0)) else None


def due(settings):
    last = when(settings["app_update"].get("last"))
    return not settings["offline"] and (last is None or not timedelta(0) <= datetime.now() - last < timedelta(days=1))


def check(settings):
    """Interroge GitHub et retient la dernière version publiée. Renvoie newer()."""
    found = [number(r.get("tag_name")) for r in netfetch.fetch_json(f"https://api.github.com/repos/{REPO}/releases?per_page=50", timeout=20)
             if not r.get("draft") and not r.get("prerelease")]
    best = max((n for n in found if n), default=None)
    settings["app_update"] = {**settings["app_update"], "last": datetime.now().isoformat(timespec="minutes"),
                              "version": ".".join(map(str, best)) if best else None}
    return newer(settings)

"""Mémoire des fichiers sains : un fichier déjà vérifié et inchangé n'est pas relu.

Deux mémoires : les fichiers vus par l'analyse rapide, et les programmes contrôlés à leur lancement (sans elle, chaque
programme serait retenu quelques secondes à sa première ouverture après chaque démarrage de l'ordinateur).

Règles de prudence :
  • un fichier n'est retenu que si TOUS les moteurs actifs l'ont vraiment analysé et déclaré sain ;
  • la moindre nouveauté (signatures, règles, bases ClamAV, version de Malryx, sensibilité) efface toute la mémoire ;
  • un fichier dont la taille, les dates (même remises ensuite à l'ancienne valeur) ou l'emplacement sur le disque ont changé
    est analysé à nouveau : voir winsys.stamp() ;
  • les analyses complètes et personnalisées relisent toujours tout ; l'analyse rapide relit toujours les programmes en
    cours et ceux du démarrage.

Fichier : en-tête, empreinte des signatures (32 o), somme de contrôle (16 o), puis 24 octets par fichier.
Les chemins ne sont pas enregistrés en clair, seulement leur empreinte.
"""
import hashlib
import os
import struct
import threading
from pathlib import Path

from .paths import data_dir

MAGIC = b"MLRXK2\x00\x00"
ROW = struct.Struct("16s8s")
FILES, PROGRAMS = "fichiers_sains.bin", "programmes_sains.bin"
LIMIT = {FILES: 1_000_000, PROGRAMS: 20_000}


def _key(path):
    return hashlib.blake2b(os.path.normcase(str(path)).encode("utf-8", "surrogatepass"), digest_size=16).digest()


def _state(stamp):
    return hashlib.blake2b(struct.pack("<5Q", *(v & 0xFFFFFFFFFFFFFFFF for v in stamp)), digest_size=8).digest()


class KnownFiles:
    def __init__(self, fingerprint, name=FILES):
        """Recharge la mémoire si elle date des mêmes signatures ; sinon part de zéro."""
        self.fp, self.name = bytes.fromhex(fingerprint), name
        self.old, self.new, self.lock, self.changed = {}, {}, threading.Lock(), False
        try:
            raw = data_dir(name).read_bytes()
        except OSError:
            return
        body = raw[56:]
        if raw[:8] == MAGIC and raw[8:40] == self.fp and len(body) % ROW.size == 0 \
                and hashlib.blake2b(body, digest_size=16).digest() == raw[40:56]:
            self.old = dict(ROW.iter_unpack(body))

    def has(self, path, stamp):
        k, s = _key(path), _state(stamp)
        with self.lock:
            if self.new.get(k, self.old.get(k)) != s:
                return False
            self.new[k] = s
        return True

    def add(self, path, stamp):
        """stamp : relevé AVANT l'analyse, pour qu'un changement pendant celle-ci ne passe pas pour vérifié."""
        with self.lock:
            if len(self.new) >= LIMIT[self.name]:
                del self.new[next(iter(self.new))]          # le plus ancien
            self.new[_key(path)] = _state(stamp)
            self.changed = True

    def save(self, complete):
        """complete : l'analyse est allée au bout, les fichiers disparus entre-temps sont donc oubliés."""
        with self.lock:
            rows = dict(self.new) if complete else {**{k: s for k, s in self.old.items() if k not in self.new}, **self.new}
            self.changed = False
        body = b"".join(ROW.pack(k, s) for k, s in list(rows.items())[-LIMIT[self.name]:])
        path = data_dir(self.name)
        tmp = Path(f"{path}.tmp")
        try:
            tmp.write_bytes(MAGIC + self.fp + hashlib.blake2b(body, digest_size=16).digest() + body)
            os.replace(tmp, path)
        except OSError:
            pass


def forget():
    for name in (FILES, PROGRAMS):
        data_dir(name).unlink(missing_ok=True)


def count():
    n = 0
    for name in (FILES, PROGRAMS):
        try:
            n += max(0, (data_dir(name).stat().st_size - 56) // ROW.size)
        except OSError:
            continue
    return n

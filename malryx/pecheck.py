"""Vérification des dépendances DLL des exécutables Windows embarqués (clamd.exe, freshclam.exe, adb.exe…).

Lit la table d'imports des fichiers PE (sans dépendance externe) et indique, pour chaque DLL importée,
si Windows pourra la charger : présente à côté de l'exe, ensemble d'API (api-ms-win-*) ou DLL système.
Les DLL du « Visual C++ Redistributable » (vcruntime140.dll, msvcp140.dll…) doivent être livrées à côté de
l'exe : en mode strict (build GitHub), leur présence dans System32 ne compte pas, car le PC de l'utilisateur
ne les a pas forcément.
"""
import os
import re
import struct
from pathlib import Path

MACHINES = {0x8664: "x64", 0x14C: "x86", 0xAA64: "ARM64", 0x1C4: "ARM"}
REDIST = re.compile(r"^(msvcp140(_\d|_codecvt_ids)?|vcruntime140(_1)?|concrt140|vccorlib140|vcomp140|mfc140u?|"
                    r"ucrtbased|vcruntime140d|msvcp140d)\.dll$", re.I)


def pe_info(path):
    """(architecture, [DLL importées]) d'un fichier PE (imports classiques ; les imports différés sont ignorés)."""
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        raise ValueError("pas un exécutable Windows")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("en-tête PE absent")
    machine, nsect = struct.unpack_from("<HH", data, pe + 4)
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dirs = opt + (112 if magic == 0x20B else 96)
    imp_rva = struct.unpack_from("<I", data, dirs + 8)[0]
    sections = []
    for i in range(nsect):
        s = opt + opt_size + 40 * i
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, s + 8)
        sections.append((va, max(vsize, rawsize), rawptr))

    def off(rva):
        for va, size, raw in sections:
            if va <= rva < va + size:
                return rva - va + raw
        raise ValueError(f"adresse 0x{rva:X} hors des sections")

    names = []
    if imp_rva:
        p = off(imp_rva)
        while True:
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, p)
            if not (oft or name_rva or ft):
                break
            o = off(name_rva)
            names.append(data[o:data.index(b"\0", o)].decode("ascii", "replace"))
            p += 20
    return MACHINES.get(machine, f"0x{machine:X}"), names


def check_folder(folder, strict=False, expect_arch="x64"):
    """Vérifie tous les .exe/.dll d'un dossier. Retourne un dict :
    {"fichiers": n, "architectures": {...}, "manquantes": {dll: [fichiers qui l'importent]},
     "système": [DLL du runtime trouvées seulement dans Windows], "mauvaise architecture": [...], "ok": bool}"""
    folder = Path(folder)
    if not folder.is_dir():
        return {"ok": False, "erreur": f"dossier absent : {folder}"}
    local = {p.name.lower() for p in folder.iterdir() if p.is_file()}
    sysdir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    archs, missing, from_system, wrong, unreadable = {}, {}, set(), [], []
    files = sorted(p for p in folder.iterdir() if p.suffix.lower() in (".exe", ".dll"))
    for f in files:
        try:
            arch, deps = pe_info(f)
        except (OSError, ValueError, struct.error) as e:
            unreadable.append(f"{f.name} ({e})")
            continue
        archs[arch] = archs.get(arch, 0) + 1
        if expect_arch and arch != expect_arch:
            wrong.append(f"{f.name} ({arch})")
        for d in deps:
            dl = d.lower()
            if dl in local or dl.startswith(("api-ms-", "ext-ms-")):
                continue
            if REDIST.match(dl):
                if not strict and (sysdir / d).exists():
                    from_system.add(d)
                    continue
                missing.setdefault(d, []).append(f.name)
                continue
            if os.name == "nt" and not (sysdir / d).exists():
                missing.setdefault(d, []).append(f.name)
    return {"fichiers": len(files), "architectures": archs, "manquantes": missing,
            "système": sorted(from_system), "mauvaise architecture": wrong, "illisibles": unreadable,
            "ok": bool(files) and not missing and not wrong and not unreadable}


def summary(res):
    """Phrase lisible pour l'interface et le diagnostic."""
    if res.get("erreur"):
        return res["erreur"]
    parts = [f"{res['fichiers']} fichiers, " + ", ".join(f"{n} {a}" for a, n in res["architectures"].items())]
    if res["manquantes"]:
        parts.append("DLL MANQUANTES : " + ", ".join(f"{d} (pour {', '.join(sorted(set(v))[:3])})"
                                                     for d, v in res["manquantes"].items()))
    if res["mauvaise architecture"]:
        parts.append("ARCHITECTURE INCOMPATIBLE : " + ", ".join(res["mauvaise architecture"]))
    if res["illisibles"]:
        parts.append("illisibles : " + ", ".join(res["illisibles"]))
    if res["système"]:
        parts.append("runtime Visual C++ pris dans Windows : " + ", ".join(res["système"]))
    if res["ok"]:
        parts.append("toutes les dépendances sont présentes")
    return " · ".join(parts)

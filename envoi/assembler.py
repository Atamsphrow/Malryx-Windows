"""Reconstitue une version de Malryx à partir de la précédente et des seules lignes nouvelles (fichiers NN.txt de ce dossier).

Rien n'est enregistré si le résultat n'est pas identique, octet par octet, à la version testée. Cette branche provisoire est
ensuite supprimée.

Format : « === fichier », puis « @ lignes_gardées_avant lignes_retirées lignes_ajoutées » suivi des lignes ajoutées.
"""
import subprocess
import sys
from pathlib import Path

BASE, BRANCH, HERE = "opus-qt-3.0.5", "opus-qt-3.0.6", Path(__file__).resolve().parent
WORK = HERE.parent.parent / "version"


def git(*a, cwd=None):
    return subprocess.run(["git", *a], cwd=cwd, check=True, stdout=subprocess.PIPE).stdout.decode("utf-8")


def read():
    files = {}
    for part in sorted(HERE.glob("[0-9]*.txt")):
        lines, i, path = part.read_bytes().decode("utf-8").split("\n")[:-1], 0, None
        while i < len(lines):
            if lines[i].startswith("=== "):
                path, i = lines[i][4:], i + 1
                continue
            before, gone, n = map(int, lines[i].removeprefix("@ ").split())
            files.setdefault(path, []).append((before, gone, lines[i + 1:i + 1 + n]))
            i += 1 + n
    return files


def rebuild(old, blocks):
    out, pos = [], 0
    for before, gone, new in blocks:
        out += old[pos:before] + new
        pos = before + gone
    return out + old[pos:]


def main():
    known = set(git("ls-tree", "-r", "--name-only", "-z", f"origin/{BASE}").split("\0"))
    git("worktree", "add", "--detach", str(WORK), f"origin/{BRANCH}")
    for path, blocks in read().items():
        name = path.removesuffix(" !")          # « ! » : fichier sans fin de ligne à la fin
        old = git("show", f"origin/{BASE}:{name}").split("\n") if name in known else [""] if name == path else []
        (WORK / name).parent.mkdir(parents=True, exist_ok=True)
        (WORK / name).write_bytes("\n".join(rebuild(old, blocks)).encode("utf-8"))
    git("add", "-A", cwd=WORK)
    tree, wanted = git("write-tree", cwd=WORK).strip(), (HERE / "pret").read_text().strip()
    if tree != wanted:
        print(f"::error title=Assemblage::Résultat {tree}, attendu {wanted} : rien n'est enregistré")
        return 1
    git("-c", "user.name=github-actions[bot]", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com", "commit",
        "--author=Atamsphrow <160473664+Atamsphrow@users.noreply.github.com>", "-F", str(HERE / "message.txt"), cwd=WORK)
    git("push", "origin", f"HEAD:refs/heads/{BRANCH}", cwd=WORK)
    git("push", "origin", "--delete", sys.argv[1])
    print(f"::notice title=Assemblage::{BRANCH} enregistrée, identique à la version testée")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Base des pages + boîtes de dialogue partagées."""
import webbrowser
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLabel, QListWidget, QPushButton, QScrollArea, QVBoxLayout, QWidget,
                               QPlainTextEdit, QMessageBox)

from ..cleaner import human
from ..settings import when
from .theme import C, VERDICT_COLORS, icon
from .widgets import icon_label, label


def scrolled(w):
    """Occupe toute la place disponible, et défile si elle manque (petit écran, ou affichage de Windows agrandi à 150 %)."""
    sa = QScrollArea(); sa.setWidgetResizable(True); sa.setWidget(w)
    return sa


class Page(QWidget):
    def __init__(self, app, title, sub=""):
        super().__init__()
        self.app = app
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(30, 24, 30, 24)
        lay.setSpacing(16)
        head = QHBoxLayout()
        tv = QVBoxLayout(); tv.setSpacing(2)
        tv.addWidget(label(title, "PageTitle"))
        if sub:
            tv.addWidget(label(sub, "PageSub"))
        head.addLayout(tv, 1)
        self.head_actions = QHBoxLayout()
        head.addLayout(self.head_actions)
        lay.addLayout(head)
        self.body = QVBoxLayout()
        self.body.setSpacing(16)
        lay.addLayout(self.body, 1)
        outer.addWidget(scrolled(inner))

    def on_show(self):
        pass


def btn(text, icon_name=None, obj=None, slot=None, color=None):
    b = QPushButton(text)
    if icon_name:
        b.setIcon(icon(icon_name, color or ("white" if obj == "Primary" else C["text"])))
    if obj:
        b.setObjectName(obj)
    if slot:
        b.clicked.connect(slot)
    b.setCursor(Qt.PointingHandCursor)
    return b


def fmt_date(iso):
    if not iso:
        return "Jamais"
    d = when(iso)
    if d is None:
        return str(iso)
    days = (datetime.now().date() - d.date()).days          # en jours du calendrier : hier 23 h n'est pas « aujourd'hui »
    return f"Aujourd'hui à {d:%H:%M}" if days == 0 else f"Hier à {d:%H:%M}" if days == 1 else f"{d:%d/%m/%Y à %H:%M}"


def choose(parent, title, text, options, danger=False):
    """Question à plusieurs réponses. Renvoie le numéro de la réponse, ou None si l'utilisateur annule."""
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(QMessageBox.Warning if danger else QMessageBox.Question)
    buttons = [box.addButton(o, QMessageBox.AcceptRole) for o in options]
    cancel = box.addButton("Annuler", QMessageBox.RejectRole)
    box.setEscapeButton(cancel); box.setDefaultButton(cancel if danger else buttons[0])
    box.exec()
    return buttons.index(box.clickedButton()) if box.clickedButton() in buttons else None


def confirm(parent, title, text, ok="Confirmer", danger=False):
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(QMessageBox.Warning if danger else QMessageBox.Question)
    yes = box.addButton(ok, QMessageBox.AcceptRole)
    box.addButton("Annuler", QMessageBox.RejectRole)
    box.exec()
    return box.clickedButton() is yes


def pick(parent, title, text, items, action):
    """Liste où choisir des éléments. Renvoie ceux qui sont sélectionnés quand l'utilisateur valide, sinon []."""
    d = QDialog(parent)
    d.setWindowTitle(title); d.setMinimumWidth(440)
    v = QVBoxLayout(d); v.setContentsMargins(22, 20, 22, 20); v.setSpacing(12)
    v.addWidget(label(text, wrap=True))
    box = QListWidget(); box.setSelectionMode(QListWidget.ExtendedSelection); box.addItems(items)
    v.addWidget(box)
    row = QHBoxLayout(); row.addStretch()
    go = btn(action, obj="Primary", slot=d.accept); go.setEnabled(False)
    box.itemSelectionChanged.connect(lambda: go.setEnabled(bool(box.selectedItems())))
    row.addWidget(go); row.addWidget(btn("Fermer", slot=d.reject))
    v.addLayout(row)
    return [i.text() for i in box.selectedItems()] if d.exec() else []


def info(parent, title, text):
    QMessageBox.information(parent, title, text)


def offer_admin(page, title, text):
    """Action refusée faute de droits : proposer de relancer Malryx en administrateur (au lieu d'un simple échec)."""
    from .. import winsys
    if winsys.IS_WIN and not winsys.is_admin():
        if confirm(page, title, f"{text}\n\nRelancer Malryx en administrateur ?", "Relancer"):
            page.app.relaunch_admin()
    else:
        info(page, title, text)


def format_report(rep, indent=""):
    """Dictionnaire de rapport → texte lisible (clé : valeur, listes et sous-dictionnaires indentés)."""
    out = []
    for k, v in rep.items():
        if isinstance(v, dict):
            out.append(f"{indent}{k} :")
            out.append(format_report(v, indent + "    "))
        elif isinstance(v, (list, tuple)):
            out.append(f"{indent}{k} :")
            out += [f"{indent}    {x}" for x in v] or [f"{indent}    (vide)"]
        else:
            out.append(f"{indent}{k} : {v}")
    return "\n".join(out)


class ReportDialog(QDialog):
    """Résultat d'un test technique, copiable pour demander de l'aide."""
    def __init__(self, parent, title, headline, rep):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(760, 520)
        v = QVBoxLayout(self)
        h = label(headline, wrap=True)
        ok = isinstance(rep, dict) and rep.get("ok")
        h.setStyleSheet(f"font-weight:600;color:{C['ok'] if ok else C['warn']}")
        v.addWidget(h)
        self.text = QPlainTextEdit(format_report(rep) if isinstance(rep, dict) else str(rep))
        self.text.setReadOnly(True)
        v.addWidget(self.text, 1)
        row = QHBoxLayout()
        cp = btn("Copier le rapport", slot=lambda: QGuiApplication.clipboard().setText(self.text.toPlainText()))
        row.addWidget(cp); row.addStretch()
        row.addWidget(btn("Fermer", obj="Primary", slot=self.accept))
        v.addLayout(row)


class DetailDialog(QDialog):
    """Fiche détaillée d'une détection."""
    def __init__(self, parent, r, actions=()):
        super().__init__(parent)
        self.setWindowTitle("Détails de la détection")
        self.setMinimumWidth(620)
        self.choice = None
        v = QVBoxLayout(self)
        v.setContentsMargins(22, 20, 22, 20)
        h = QHBoxLayout()
        col = VERDICT_COLORS.get(r.get("verdict"), C["warn"])
        h.addWidget(icon_label("alert", col, 34))
        tv = QVBoxLayout()
        t = label(r.get("threat") or r.get("verdict", ""), "Section"); t.setStyleSheet(f"color:{col};font-size:14pt")
        tv.addWidget(t)
        tv.addWidget(label(r.get("verdict", ""), muted=True))
        h.addLayout(tv, 1)
        v.addLayout(h)
        for k, val in (("Élément", r.get("package") or r.get("path")), ("SHA-256", r.get("sha256") or "—"),
                       ("Taille", human(r["size"]) if r.get("size") else "—"),
                       ("Détecté le", fmt_date(r.get("time") or r.get("date") or "—")), ("Action", r.get("action"))):
            if k == "Action" and not val:
                continue
            row = QHBoxLayout()
            kl = label(k, muted=True); kl.setFixedWidth(90)
            vl = QLabel(str(val)); vl.setWordWrap(True); vl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            row.addWidget(kl); row.addWidget(vl, 1)
            v.addLayout(row)
        v.addWidget(label("Pourquoi Malryx l'a signalé", "Section"))
        reasons = QPlainTextEdit("\n".join("• " + x for x in r.get("reasons") or []))
        reasons.setReadOnly(True); reasons.setMaximumHeight(150)
        v.addWidget(reasons)
        bar = QHBoxLayout()
        if r.get("sha256"):
            bar.addWidget(btn("Copier le hash", slot=lambda: QGuiApplication.clipboard().setText(r["sha256"])))
            bar.addWidget(btn("Voir sur VirusTotal", "eye",
                              slot=lambda: webbrowser.open(f"https://www.virustotal.com/gui/file/{r['sha256']}")))
        bar.addStretch()
        for text, key, obj in actions:
            bar.addWidget(btn(text, obj=obj, slot=lambda _=False, k=key: self._pick(k)))
        bar.addWidget(btn("Fermer", slot=self.reject))
        v.addLayout(bar)

    def _pick(self, k):
        self.choice = k
        self.accept()


class RansomwareDialog(QDialog):
    def __init__(self, parent, data):
        super().__init__(parent)
        self.setWindowTitle("Malryx – Ransomware")
        self.setWindowFlag(Qt.WindowStaysOnTopHint)
        self.setMinimumWidth(560)
        self.choice = None
        v = QVBoxLayout(self)
        v.setContentsMargins(24, 22, 24, 22)
        h = QHBoxLayout()
        h.addWidget(icon_label("shield-off", C["bad"], 44))
        tv = QVBoxLayout()
        t = label("Activité de ransomware détectée", "HeroTitle"); t.setStyleSheet(f"color:{C['bad']};font-size:16pt")
        tv.addWidget(t)
        tv.addWidget(label(data["reason"], muted=True, wrap=True))
        h.addLayout(tv, 1)
        v.addLayout(h)
        sus = self.suspended = data.get("suspended") or []
        if sus:
            p = sus[0]
            v.addWidget(label(f"Le programme <b>{p['name']}</b> (PID {p['pid']}) a été <b>suspendu</b> : "
                              f"il a écrit {p['written_mb']} Mo en une seconde.<br><span style='color:{C['muted']}'>{p['exe']}</span>",
                              wrap=True))
        else:
            v.addWidget(label("Aucun processus n'a pu être identifié. Fermez les programmes inconnus et lancez une analyse.", wrap=True))
        bar = QHBoxLayout(); bar.addStretch()
        if sus:
            bar.addWidget(btn("C'est un programme de confiance", slot=lambda: self._pick("resume")))
            bar.addWidget(btn("Arrêter et mettre en quarantaine", "trash", "Danger", slot=lambda: self._pick("kill")))
        else:
            bar.addWidget(btn("Fermer", slot=self.reject))
            bar.addWidget(btn("Lancer une analyse", "search", "Primary", slot=lambda: self._pick("scan")))
        v.addLayout(bar)

    def _pick(self, k):
        self.choice = k
        self.accept()

    def reject(self):
        """Fermer sans choisir laisserait le programme figé pour toujours."""
        if not self.suspended:
            super().reject()


class _Absent:
    """Remplaçant neutre : tout attribut, tout appel → rien (évite les erreurs en cascade)."""
    def __getattr__(self, name):
        return _Absent()

    def __call__(self, *a, **k):
        return _Absent()

    def __bool__(self):
        return False

    def __iter__(self):
        return iter(())


class ErrorPage(Page):
    """Affichée à la place d'une page qui n'a pas pu se construire : le reste de Malryx reste utilisable."""
    def __init__(self, app, title, error_text, report_path=None):
        super().__init__(app, title, "Cette page n'a pas pu s'afficher. Le reste de Malryx fonctionne normalement.")
        from .widgets import Card
        c = Card()
        c.lay.addWidget(label("Détail technique de l'erreur (à transmettre pour obtenir de l'aide) :", wrap=True))
        t = QPlainTextEdit(error_text); t.setReadOnly(True); t.setMinimumHeight(260)
        c.lay.addWidget(t)
        bar = QHBoxLayout()
        bar.addWidget(btn("Copier l'erreur", slot=lambda: QGuiApplication.clipboard().setText(error_text)))
        if report_path:
            from .. import winsys
            bar.addWidget(btn("Ouvrir le dossier des journaux", "folder",
                              slot=lambda: winsys.open_folder(report_path.parent)))
        bar.addStretch()
        c.lay.addLayout(bar)
        self.body.addWidget(c)
        self.body.addStretch()

    def on_show(self):
        pass

    def __getattr__(self, name):
        # attributs propres à la page d'origine (boutons, tableaux…) : neutralisés
        if name.startswith("__"):
            raise AttributeError(name)
        return _Absent()

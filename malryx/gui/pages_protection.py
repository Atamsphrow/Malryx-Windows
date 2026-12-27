"""Page Protection : couches de protection en temps réel + dossiers surveillés + activité en direct."""
from datetime import datetime
from pathlib import Path

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QListWidgetItem, QFileDialog, QHBoxLayout, QInputDialog, QListWidget, QTableWidgetItem,
                               QVBoxLayout)

from .. import elevate, webprotect, winsys
from ..settings import norm
from .common import Page, btn, info
from .theme import C, icon
from .widgets import Card, Table, Toggle, icon_label, label
from .workers import TaskWorker

LAYERS = [
    ("realtime", "shield-check", "Protection contre les malwares",
     "Analyse instantanée de chaque fichier téléchargé, créé, copié ou renommé dans les dossiers sensibles."),
    ("exec_guard", "stop", "Protection à l'exécution",
     "Chaque programme lancé est vérifié avant de pouvoir agir : s'il est malveillant, il est bloqué et mis en quarantaine."),
    ("behavior_guard", "alert", "Anti-exploit (comportement)",
     "Bloque les attaques sans fichier : document Office qui lance PowerShell, commandes encodées, mshta/regsvr32/certutil détournés, suppression des sauvegardes."),
    ("ransomware", "shield", "Anti-ransomware",
     "Fichiers-appâts cachés et détection des chiffrements massifs : le programme fautif est suspendu immédiatement."),
    ("web_protection", "eye", "Protection Web",
     "Bloque l'accès aux sites qui distribuent des malwares ou font de l'hameçonnage, dans tous les navigateurs."),
    ("startup_guard", "zap", "Protection du démarrage",
     "Signale et bloque tout programme qui s'ajoute au démarrage de Windows (persistance des malwares)."),
    ("usb_monitor", "usb", "Périphériques USB",
     "Surveille les clés USB et disques externes dès leur branchement."),
    ("android_monitor", "phone", "Téléphones Android",
     "Analyse les téléphones branchés (débogage USB) et chaque nouvelle application installée."),
    ("auto_quarantine", "box", "Quarantaine automatique",
     "Isole les menaces confirmées sans demander. Les éléments simplement suspects ne sont jamais isolés automatiquement."),
]


class ProtectionPage(Page):
    def __init__(self, app):
        super().__init__(app, "Protection en temps réel", "Malryx vous protège en continu, même quand la fenêtre est fermée")
        self.toggles = {}
        grid_card = Card(spacing=4)
        for key, ic, title, desc in LAYERS:
            row = QHBoxLayout(); row.setContentsMargins(0, 8, 0, 8)
            row.addWidget(icon_label(ic, C["accent"], 24))
            tv = QVBoxLayout(); tv.setSpacing(2)
            t = label(title); t.setStyleSheet("font-weight:700;font-size:10.5pt")
            tv.addWidget(t); tv.addWidget(label(desc, muted=True, wrap=True))
            if key == "web_protection":
                self.web_info = label("", muted=True, wrap=True)
                tv.addWidget(self.web_info)
                wb = QHBoxLayout()
                self.web_btns = [btn("Mettre à jour la liste", "download", slot=self._web_update),
                                 btn("Bloquer un site", "plus", slot=self._web_add), btn("Débloquer un site", "minus", slot=self._web_allow)]
                for b in self.web_btns:
                    wb.addWidget(b)
                wb.addStretch()
                tv.addLayout(wb)
            if key == "exec_guard":
                self.exec_mode = label("", muted=True, wrap=True)
                tv.addWidget(self.exec_mode)
            if key == "usb_monitor":
                self.usb_auto = Toggle(app.settings["usb_autoscan"])
                self.usb_auto.toggled.connect(lambda v: app.settings.__setitem__("usb_autoscan", v))
                ul = QHBoxLayout(); ul.addWidget(self.usb_auto); ul.addWidget(label("Analyser automatiquement chaque clé branchée", muted=True)); ul.addStretch()
                tv.addLayout(ul)
            row.addLayout(tv, 1)
            tg = Toggle(app.settings[key] if key != "web_protection" else webprotect.is_enabled())
            tg.setAccessibleName(title)
            tg.toggled.connect(lambda v, k=key: self._set(k, v))
            self.toggles[key] = tg
            row.addWidget(tg)
            grid_card.lay.addLayout(row)
            if key != LAYERS[-1][0]:
                sep = label(); sep.setFixedHeight(1); sep.setStyleSheet(f"background:{C['border']}")
                grid_card.lay.addWidget(sep)
        self.body.addWidget(grid_card)

        h = QHBoxLayout(); h.setSpacing(16)
        dirs = Card()
        hd = QHBoxLayout(); hd.addWidget(label("Dossiers surveillés", "Section")); hd.addStretch()
        hd.addWidget(btn("Ajouter", "plus", slot=self._add_dir)); hd.addWidget(btn("Retirer", "minus", slot=self._rm_dir))
        dirs.lay.addLayout(hd)
        self.dir_list = QListWidget(); self.dir_list.setMinimumHeight(220)
        dirs.lay.addWidget(self.dir_list)
        h.addWidget(dirs, 2)
        act = Card()
        act.lay.addWidget(label("Activité en direct", "Section"))
        self.live = Table(["Heure", "Type", "Élément", "Action"], stretch_col=2, path_col=2, hint="Rien à signaler depuis l'ouverture de Malryx.")
        self.live.setMinimumHeight(220)
        act.lay.addWidget(self.live)
        h.addWidget(act, 3)
        self.body.addLayout(h)
        self.on_show()

    def _set(self, key, v):
        a = self.app
        if key == "realtime":           # demande une durée, peut être annulé : la fenêtre principale s'occupe de tout
            a.set_realtime(v)
            return
        if key == "web_protection":
            self._web(lambda progress: webprotect.switch(v, progress), lambda n: self._web_done(v, n))
            return
        a.settings[key] = v
        if key == "ransomware" and a.rtp.running:
            (a.ransomware.deploy() if v else a.ransomware.remove())
        if key in ("exec_guard", "behavior_guard") and a.rtp.running:
            if a.settings["exec_guard"] or a.settings["behavior_guard"]:
                a.execguard.start()
            else:
                a.execguard.stop()
            self.on_show()
        a.log(f"{dict((k, t) for k, _, t, _ in LAYERS)[key]} : {'activé' if v else 'désactivé'}")
        a.refresh_all()

    # ------------------------------------------------------------------ Protection Web
    def _web(self, fn, done):
        """Télécharger la liste, l'écrire dans Windows : en arrière-plan. `done` n'est appelé qu'en cas de réussite."""
        def finished(r):
            self._web_busy(False)
            self.on_show()              # d'abord : la page ne doit pas rester sur « Téléchargement… » derrière un message
            if isinstance(r, Exception) and not isinstance(r, elevate.Cancelled):       # refusé dans la question de Windows : rien à dire
                info(self, "Protection Web", str(r) if isinstance(r, ValueError) else
                     "Windows refuse de modifier le fichier hosts : relancez Malryx en administrateur (Réglages → Avancé)."
                     if isinstance(r, PermissionError) else f"Opération impossible : {r}")
            elif not isinstance(r, Exception):
                done(r)
            self.app.refresh_all()
        self._web_busy(True)
        self._w = TaskWorker(fn)
        self._w.progress.connect(self.web_info.setText)
        self._w.result.connect(finished)
        self._w.start()

    def _web_busy(self, on):
        for w in (*self.web_btns, self.toggles["web_protection"]):
            w.setEnabled(not on)

    def _web_done(self, v, n):
        self.app.settings["web_protection"] = v
        self.app.log(f"Protection Web {'activée' if v else 'désactivée'}" + (f" ({n} domaines)" if v else ""))

    @staticmethod
    def _apply(progress):
        """Applique la liste modifiée si la protection est active. Faux si l'utilisateur refuse la demande de Windows."""
        if webprotect.is_enabled() and webprotect.outdated():
            try:
                webprotect.switch(True, progress)
            except elevate.Cancelled:
                return False
        return True

    LATER = "\n\nWindows n'a pas eu votre autorisation : le changement sera appliqué à la prochaine activation de la Protection Web."

    def _web_update(self):
        def work(progress):
            progress("Téléchargement de la liste des sites malveillants…")
            try:
                n = webprotect.update_list()
            except Exception as e:
                have = len(webprotect.domains())
                raise RuntimeError(f"{e}" + (f"\n\nLa liste actuelle ({have} sites) reste utilisée." if have else ""))
            return n, self._apply(progress)

        def done(r):
            self.app.log(f"Protection Web : liste mise à jour ({r[0]} domaines)")
            info(self, "Protection Web", f"Liste à jour : {r[0]} sites malveillants." + ("" if r[1] else self.LATER))
        self._web(work, done)

    def _web_change(self, change, text, said):
        def work(progress):
            return change(text), self._apply(progress)

        def done(r):
            self.app.log(f"Protection Web : {r[0]} {said}")
            info(self, "Protection Web", f"{r[0]} est {said}." + (
                "" if webprotect.is_enabled() else "\n\nActivez la Protection Web pour que la liste soit utilisée.") + ("" if r[1] else self.LATER) +
                "\n\nRedémarrez votre navigateur si le changement ne se voit pas tout de suite.")
        self._web(work, done)

    def _web_add(self):
        d, ok = QInputDialog.getText(self, "Bloquer un site", "Site à bloquer (ex. site-dangereux.com) :")
        if ok and d.strip():
            self._web_change(webprotect.add_custom, d, "bloqué")

    def _web_allow(self):
        d, ok = QInputDialog.getItem(self, "Débloquer un site", "Choisissez un site que vous avez bloqué,\nou écrivez l'adresse d'un site "
                                     "bloqué par erreur :", webprotect.custom(), 0, True)
        if ok and d.strip():
            self._web_change(webprotect.unblock, d, "débloqué")

    def _add_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Dossier à surveiller")
        if d:
            s = self.app.settings
            d = str(Path(d))
            if norm(d) not in map(norm, [*s["extra_dirs"], *winsys.risky_dirs()]):
                s["extra_dirs"] = s["extra_dirs"] + [d]
                self.app.rtp.refresh_dirs()
            self.on_show()

    def _rm_dir(self):
        s = self.app.settings
        sel = [it.text() for it in self.dir_list.selectedItems()]
        gone = [t for t in sel if t in s["extra_dirs"]]
        if gone:
            s["extra_dirs"] = [x for x in s["extra_dirs"] if x not in gone]
            self.app.rtp.refresh_dirs()         # sinon le dossier restait surveillé jusqu'au redémarrage de Malryx
            self.on_show()
        else:
            info(self, "Dossiers surveillés", "Les dossiers sensibles de Windows sont toujours surveillés." if sel else
                 "Cliquez d'abord sur le dossier à retirer.")

    def add_live(self, kind, item, action, color=None):
        self.live.insertRow(0)
        for c, v in enumerate((f"{datetime.now():%H:%M:%S}", kind, item, action)):
            it = QTableWidgetItem(v); it.setToolTip(v)
            if c == 1 and color:
                it.setForeground(QColor(color))
            self.live.setItem(0, c, it)
        if self.live.rowCount() > 300:
            self.live.removeRow(300)

    def on_show(self):
        s = self.app.settings
        for k, t in self.toggles.items():
            t.setChecked(webprotect.is_enabled() if k == "web_protection" else s[k])
        self.dir_list.clear()
        for d in winsys.risky_dirs():
            self.dir_list.addItem(QListWidgetItem(icon("shield", C["muted"], 16), str(d)))
        for d in s["extra_dirs"]:
            self.dir_list.addItem(QListWidgetItem(icon("folder", C["accent"], 16), d))
        eg = self.app.execguard
        self.exec_mode.setText(f"Mode : {eg.mode}" + ("" if eg.kernel else
                               " · installez le pilote noyau (Réglages → Avancé) pour bloquer avant même le démarrage"))
        n = len(webprotect.domains())
        self.web_info.setText(f"{n:,} domaines malveillants dans la liste".replace(",", " ") +
                              (" · active" if webprotect.is_enabled() else "") +
                              ("" if winsys.is_admin() or not winsys.IS_WIN else " · Windows vous demandera l'autorisation"))

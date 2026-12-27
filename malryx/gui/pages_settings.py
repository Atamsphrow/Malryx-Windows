"""Page Réglages."""
import re
import sys
from datetime import datetime

from PySide6.QtCore import Qt, QTime, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QComboBox, QFileDialog, QHBoxLayout, QLineEdit, QTimeEdit, QWidget

from .. import appupdate, known, packs, winsys
from ..engine import user_hashes_file, user_rules_dir
from ..kernel import KernelClient
from ..paths import VERSION, data_dir, resource
from ..settings import SENSITIVITY, clock
from .common import Page, ReportDialog, btn, confirm, info
from .theme import C
from .widgets import Card, SettingRow, Toggle, label
from .workers import FuncWorker, TaskWorker

DAYS = ["Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche"]


class SettingsPage(Page):
    def __init__(self, app):
        super().__init__(app, "Réglages", "Personnalisez le comportement de Malryx")
        s = app.settings

        def toggle(key, cb=None):
            t = Toggle(s[key])

            def changed(v):
                s[key] = v
                if cb and cb(v) is False:       # refusé par Windows : l'interrupteur montre l'état réel
                    s[key] = not v
                    t.setChecked(not v)
            t.toggled.connect(changed)
            return t

        # ---------- nouvelle version ----------
        self.new_ver = Card(spacing=8)
        self.new_txt = label("", "Section")
        self.new_ver.lay.addWidget(self.new_txt)
        self.new_ver.lay.addWidget(label("Vos réglages, votre quarantaine et votre historique sont conservés.", muted=True, wrap=True))
        self.new_ver.lay.addWidget(btn("Ouvrir la page de téléchargement", "download", "Primary", slot=self._open_release), 0, Qt.AlignLeft)
        self.body.addWidget(self.new_ver)

        # ---------- général ----------
        g = Card(spacing=0); g.lay.addWidget(label("Général", "Section"))
        self.auto_tg = toggle("start_with_windows", app.set_autostart)
        self.menu_tg = toggle("explorer_menu", app.set_explorer_menu)
        g.lay.addWidget(SettingRow("Lancer Malryx au démarrage de Windows", "Recommandé : la protection démarre avec la session.",
                                   self.auto_tg))
        g.lay.addWidget(SettingRow("Réduire dans la zone de notification", "Fermer la fenêtre laisse la protection active.",
                                   toggle("minimize_to_tray")))
        g.lay.addWidget(SettingRow("Notifications", "Afficher une notification à chaque menace bloquée.", toggle("notifications")))
        g.lay.addWidget(SettingRow("Menu « Analyser avec Malryx »", "Ajoute l'analyse au clic droit de l'Explorateur Windows.",
                                   self.menu_tg))
        self.body.addWidget(g)

        # ---------- planification ----------
        p = Card(spacing=0); p.lay.addWidget(label("Analyse planifiée", "Section"))
        sc = s["schedule"]
        en = Toggle(sc["enabled"]); en.toggled.connect(lambda v: self._sched("enabled", v))
        p.lay.addWidget(SettingRow("Activer l'analyse automatique", "Malryx doit être ouvert (dans la zone de notification).", en))
        row = QWidget(); h = QHBoxLayout(row); h.setContentsMargins(0, 6, 0, 6)
        self.freq = QComboBox(); self.freq.addItems(["quotidienne", "hebdomadaire"]); self.freq.setCurrentText(sc["freq"])
        self.freq.currentTextChanged.connect(lambda v: self._sched("freq", v))
        self.day = QComboBox(); self.day.addItems(DAYS); self.day.setCurrentIndex(sc["day"])
        self.day.currentIndexChanged.connect(lambda v: self._sched("day", v))
        self.time = QTimeEdit(QTime(*clock(sc["time"]))); self.time.setDisplayFormat("HH:mm")
        self.time.timeChanged.connect(lambda t: self._sched("time", t.toString("HH:mm")))
        self.stype = QComboBox(); self.stype.addItems(["rapide", "complète"]); self.stype.setCurrentText(sc["type"])
        self.stype.currentTextChanged.connect(lambda v: self._sched("type", v))
        for lab, wdg in (("Fréquence", self.freq), ("Jour", self.day), ("Heure", self.time), ("Type", self.stype)):
            h.addWidget(label(lab, muted=True)); h.addWidget(wdg); h.addSpacing(10)
        h.addStretch()
        p.lay.addWidget(row)
        self.body.addWidget(p)

        # ---------- connexion & signatures ----------
        n = Card(spacing=0); n.lay.addWidget(label("Connexion et signatures", "Section"))
        self.net_state = label("", wrap=True)
        n.lay.addWidget(self.net_state)
        self.net_mode = QComboBox()
        self.net_mode.addItems(["Automatique : en ligne seulement en Wi-Fi", "En ligne sur toute connexion", "Jamais : 100 % hors ligne"])
        self.net_mode.setCurrentIndex({"wifi": 0, "any": 1, "never": 2}[s["network_mode"]])
        self.net_mode.currentIndexChanged.connect(self._net_mode)
        n.lay.addWidget(SettingRow("Accès à Internet", "Hors connexion autorisée, Malryx n'ouvre AUCUNE connexion réseau. En ligne : "
                                   "mises à jour automatiques, VirusTotal, winget, liste Web.", self.net_mode))
        n.lay.addWidget(SettingRow("Économiser les connexions limitées", "Partage de connexion du téléphone, forfait mobile : seules les "
                                   "petites mises à jour incrémentales sont téléchargées, jamais les bases complètes.", toggle("metered_saver")))
        self.sig_age = label("", wrap=True)
        n.lay.addWidget(self.sig_age)
        pr = QHBoxLayout(); pr.setContentsMargins(0, 8, 0, 0)
        self.upd_now = btn("Mettre à jour maintenant", "download", slot=app.update_signatures)
        pr.addWidget(self.upd_now)
        self.imp_btn = btn("Importer un pack (clé USB)", "usb", slot=lambda: self.import_pack())
        self.exp_btn = btn("Exporter un pack pour un autre PC", "folder", slot=self._export_pack)
        pr.addWidget(self.imp_btn); pr.addWidget(self.exp_btn)
        pr.addStretch()
        n.lay.addLayout(pr)
        n.lay.addWidget(label("Pack de signatures : fichier « malryx-signatures-AAAAMMJJ.zip » de la release « signatures » de votre dépôt "
                              "GitHub, à copier sur une clé USB. Malryx le propose automatiquement quand la clé est branchée.",
                              muted=True, wrap=True))
        self.body.addWidget(n)

        # ---------- moteurs ----------
        m = Card(spacing=0); m.lay.addWidget(label("Moteurs de détection", "Section"))
        self.clam_info = label("", muted=True, wrap=True)
        clam_row = QWidget(); ch = QHBoxLayout(clam_row); ch.setContentsMargins(0, 0, 0, 0)
        self.upd_btn = btn("Mettre à jour", "download", slot=app.update_signatures)
        ch.addWidget(self.upd_btn); ch.addWidget(toggle("clamav", app.set_clamav))
        m.lay.addWidget(SettingRow("Moteur ClamAV", "Des millions de signatures. Utilise environ 1,2 Go de mémoire vive.", clam_row))
        self.clam_state = label("", wrap=True)
        self.clam_state.setTextInteractionFlags(Qt.TextSelectableByMouse)
        m.lay.addWidget(self.clam_state)
        diag = QHBoxLayout(); diag.setContentsMargins(0, 6, 0, 6)
        self.clam_test_btn = btn("Tester ClamAV", "check", slot=self._clam_test)
        self.clam_test_btn.setToolTip("Vérifie le moteur, ses DLL, ses bases et la détection du fichier de test EICAR (en mémoire).")
        self.clam_restart_btn = btn("Redémarrer ClamAV", "refresh", slot=self._clam_restart)
        diag.addWidget(self.clam_test_btn); diag.addWidget(self.clam_restart_btn); diag.addStretch()
        m.lay.addLayout(diag)
        m.lay.addWidget(self.clam_info)
        m.lay.addWidget(SettingRow("Mises à jour automatiques", "Télécharge les nouvelles signatures une fois par jour et prévient quand une "
                                   "nouvelle version de Malryx est publiée.", toggle("update_auto")))
        self.mir = QLineEdit(s["mirror_repo"]); self.mir.setPlaceholderText("propriétaire/dépôt")
        self.mir.setMinimumWidth(230); self.mir.setMaximumWidth(280)
        self.mir.editingFinished.connect(self._mirror)
        m.lay.addWidget(SettingRow("Miroir de signatures (GitHub)", "Utilisé si les serveurs ClamAV sont injoignables (DNS bloqué, "
                                   "limite atteinte). Publié chaque jour par le workflow « signatures » de votre dépôt.", self.mir))
        sens = QComboBox()
        for value, text in SENSITIVITY.items():
            sens.addItem(text, value)
        i = sens.findData(s["sensitivity"])
        sens.setCurrentIndex(i if i >= 0 else 1)
        sens.currentIndexChanged.connect(lambda i: (s.__setitem__("sensitivity", sens.itemData(i)), app.engine.forget()))
        m.lay.addWidget(SettingRow("Sensibilité de l'heuristique", "Élevée : détecte plus de menaces inconnues, mais plus de faux positifs.", sens))
        mem = QWidget(); mh = QHBoxLayout(mem); mh.setContentsMargins(0, 0, 0, 0)
        self.forget_btn = btn("Oublier", "refresh", slot=self._forget)
        self.forget_btn.setToolTip("La prochaine analyse rapide relira tous les fichiers.")
        mh.addWidget(self.forget_btn); mh.addWidget(toggle("remember_clean", self._remember))
        m.lay.addWidget(SettingRow("Ne pas relire les fichiers déjà vérifiés", "Analyse rapide et lancement des programmes : un fichier déclaré "
                                   "sain et inchangé depuis n'est pas relu. Tout est relu après chaque mise à jour des signatures. "
                                   "L'analyse complète relit toujours tout.", mem))
        self.mem_info = label("", muted=True, wrap=True)
        m.lay.addWidget(self.mem_info)
        self.body.addWidget(m)

        # ---------- VirusTotal ----------
        v = Card(spacing=0); v.lay.addWidget(label("VirusTotal (70 antivirus)", "Section"))
        v.lay.addWidget(label("Les fichiers douteux sont vérifiés auprès de VirusTotal. Seule l'empreinte SHA-256 est envoyée, jamais le fichier. "
                              "Clé gratuite sur virustotal.com (4 requêtes / minute).", muted=True, wrap=True))
        kr = QWidget(); kh = QHBoxLayout(kr); kh.setContentsMargins(0, 8, 0, 8)
        self.vt = QLineEdit(s["vt_key"]); self.vt.setEchoMode(QLineEdit.Password); self.vt.setPlaceholderText("Clé API VirusTotal")
        self.vt.editingFinished.connect(self._vt_key)
        self.vt_btn = btn("Tester", slot=self._vt_test)
        kh.addWidget(self.vt, 1); kh.addWidget(self.vt_btn)
        v.lay.addWidget(kr)
        v.lay.addWidget(SettingRow("Utiliser VirusTotal", "Uniquement quand Malryx est en ligne (Wi-Fi).",
                                   toggle("use_vt", lambda on: app.engine.forget())))
        self.body.addWidget(v)

        # ---------- signatures personnalisées ----------
        c = Card(spacing=8); c.lay.addWidget(label("Signatures personnalisées", "Section"))
        c.lay.addWidget(label("Importez des listes de hashes (exports MalwareBazaar, CSV, TXT) ou ajoutez vos propres règles YARA.", muted=True, wrap=True))
        r = QHBoxLayout()
        self.hash_btn = btn("Importer des hashes", "download", slot=self._import)
        self.reload_btn = btn("Recharger les règles", "refresh", slot=self._reload)
        r.addWidget(self.hash_btn)
        r.addWidget(btn("Dossier des règles YARA", "folder", slot=lambda: winsys.open_folder(user_rules_dir())))
        r.addWidget(self.reload_btn)
        r.addStretch()
        c.lay.addLayout(r)
        self.sig_info = label("", muted=True, wrap=True)
        c.lay.addWidget(self.sig_info)
        self.body.addWidget(c)

        # ---------- avancé ----------
        a = Card(spacing=8); a.lay.addWidget(label("Avancé", "Section"))
        self.adm = label("", muted=True, wrap=True)
        a.lay.addWidget(self.adm)
        r = QHBoxLayout()
        self.adm_btn = btn("Relancer en administrateur", "shield", slot=app.relaunch_admin)
        r.addWidget(self.adm_btn)
        r.addWidget(btn("Dossier des données", "folder", slot=lambda: winsys.open_folder(data_dir())))
        self.ver_btn = btn("Rechercher une nouvelle version", "download", slot=self._check_version)
        r.addWidget(self.ver_btn)
        r.addStretch()
        a.lay.addLayout(r)
        a.lay.addWidget(label("Pilote noyau Malryx (expérimental)", "Section"))
        a.lay.addWidget(label("Bloque les malwares AVANT leur démarrage : Windows demande l'avis de Malryx à chaque création de "
                              "processus. Nécessite le mode test de Windows (Secure Boot désactivé) : à réserver à une VM ou au PC de démonstration.",
                              muted=True, wrap=True))
        self.drv = label("", wrap=True)
        a.lay.addWidget(self.drv)
        r2 = QHBoxLayout()
        self.drv_inst = btn("Installer le pilote (mode test)", "download", slot=lambda: self._driver(False))
        self.drv_uninst = btn("Désinstaller le pilote", "trash", slot=lambda: self._driver(True))
        r2.addWidget(self.drv_inst); r2.addWidget(self.drv_uninst); r2.addStretch()
        a.lay.addLayout(r2)
        a.lay.addWidget(label(f"Malryx {VERSION} · Python {sys.version.split()[0]} · données : {data_dir()}", muted=True, wrap=True))
        self.body.addWidget(a)
        self.body.addStretch()
        self.on_show()

    # ------------------------------------------------------------------ nouvelle version
    def _open_release(self):
        v = appupdate.newer(self.app.settings)
        if v:
            QDesktopServices.openUrl(QUrl(appupdate.page(v)))

    def _check_version(self):
        if self.app.settings["offline"]:
            info(self, "Nouvelle version", "Malryx est hors ligne : connectez-vous à un Wi-Fi pour rechercher une nouvelle version."); return
        self.ver_btn.setEnabled(False)

        def done(r):
            self.ver_btn.setEnabled(True)
            self.on_show()
            if isinstance(r, Exception):
                info(self, "Nouvelle version", f"Recherche impossible : {r}")
            elif r:
                if confirm(self, "Nouvelle version", f"Malryx {r} est disponible (vous utilisez la version {VERSION}).",
                           "Ouvrir la page de téléchargement"):
                    self._open_release()
            else:
                info(self, "Nouvelle version", f"Vous utilisez déjà la dernière version ({VERSION}).")
        if not self.app.check_app_update(done):         # recherche quotidienne déjà en cours
            self.ver_btn.setEnabled(True)

    # ------------------------------------------------------------------ mémoire des fichiers sains
    def _forget(self):
        e = self.app.engine
        e.programs = None                               # sinon forget() la réenregistrerait
        known.forget()
        e.forget()
        self.app.log("Fichiers déjà vérifiés : mémoire effacée")
        self.on_show()

    def _remember(self, on):
        if on:
            self.app.engine.forget()
        else:
            self._forget()
        self.on_show()

    def _mirror(self):
        """« https://github.com/moi/depot » est accepté ; une saisie inutilisable est remplacée par la valeur précédente."""
        m = re.fullmatch(r"(?:https?://)?(?:www\.)?(?:github\.com/)?([\w.-]+/[\w.-]+?)(?:\.git)?/?", self.mir.text().strip())
        if m or not self.mir.text().strip():
            self.app.settings["mirror_repo"] = m[1] if m else ""
        self.mir.setText(self.app.settings["mirror_repo"])

    def _vt_key(self):
        key = self.vt.text().strip()
        if key != self.app.settings["vt_key"]:
            self.app.settings["vt_key"] = key
            self.app.engine.forget()

    def _driver(self, uninstall):
        d = resource("vendor", "driver")
        script, sys_file = d / "install-driver.ps1", d / "MalryxFlt.sys"
        if not script.exists() or (not uninstall and not sys_file.exists()):
            info(self, "Pilote noyau", "Cette version de Malryx n'embarque pas le pilote compilé.\n"
                 "Compilez-le avec driver\\build-driver.cmd puis relancez build.ps1 (voir driver\\README.md).")
            return
        args = f'-NoProfile -ExecutionPolicy Bypass -NoExit -File "{script}" -Sys "{sys_file}"' + (" -Uninstall" if uninstall else "")
        if winsys.relaunch_as_admin("powershell.exe", args):        # faux : l'utilisateur a refusé la demande de Windows
            info(self, "Pilote noyau", "Suivez les instructions dans la fenêtre PowerShell.\n" +
                 ("Redémarrez ensuite l'ordinateur." if uninstall else "Après l'installation, relancez Malryx en administrateur."))

    def _sched(self, k, v):
        sc = {**self.app.settings["schedule"], k: v}
        if k != "type":         # prochain rendez-vous seulement : changer l'heure ne lance pas une analyse dans la minute
            sc["last"] = datetime.now().isoformat(timespec="minutes")
        self.app.settings["schedule"] = sc
        self.day.setEnabled(sc["freq"] == "hebdomadaire")

    def _net_mode(self, i):
        self.app.settings["network_mode"] = ["wifi", "any", "never"][i]
        self.net_state.setText("Vérification de la connexion…")
        self.app.netmon.refresh()

    # ------------------------------------------------------------------ packs de signatures
    def _busy_packs(self, on):
        for b in (self.upd_now, self.imp_btn, self.exp_btn):
            b.setEnabled(not on)

    def _pack_job(self, fn, done):
        """Lire ou écrire un pack, c'est 300 Mo : toujours en arrière-plan."""
        self._busy_packs(True)
        w = self._pw = TaskWorker(fn)
        w.progress.connect(self.sig_age.setText)
        w.result.connect(lambda r: (self._busy_packs(False), self.on_show(), done(r)))
        w.start()

    def import_pack(self, path=None):
        if not path:
            path, _ = QFileDialog.getOpenFileName(self, "Pack de signatures Malryx", "", "Pack Malryx (malryx-signatures*.zip);;Archive zip (*.zip)")
        if path:
            self._pack_job(lambda progress: packs.inspect(path, progress),
                           lambda r: info(self, "Pack refusé", str(r)) if isinstance(r, Exception) else self.offer_pack(r))

    def offer_pack(self, inf):
        """Pack vérifié : demander à l'utilisateur s'il veut l'installer."""
        d = inf["date"].strftime("%d/%m/%Y à %H:%M") if inf["date"] else "date inconnue"
        msg = f"Pack du {d} · {inf['size'] / 1e6:.0f} Mo · {len(inf['files'])} fichier(s)\n"
        msg += "Signature numérique : VALIDE ✔" if inf["signed"] else "⚠ Pack NON signé (aucune clé publique configurée dans cette version)."
        if not inf["newer"]:
            msg += "\n\nCe pack n'est pas plus récent que les signatures installées."
        if not confirm(self, "Importer le pack de signatures", msg + "\n\nInstaller ce pack ?", "Installer", not inf["signed"]):
            return

        def work(progress):
            done = packs.install(inf["path"], self.app.clamav.db_dir, progress)
            if self.app.settings["clamav"]:
                progress("Chargement des nouvelles signatures…")
                self.app.clamav.reload_or_start()
            self.app.engine.reload()
            return done
        self._pack_job(work, self._imported)

    def _imported(self, r):
        if isinstance(r, Exception):
            info(self, "Import impossible", str(r))
        else:
            self.app.settings.data["stats"]["last_update"] = datetime.now().isoformat(timespec="minutes")
            self.app.settings.save()
            self.app.log(f"Pack de signatures importé : {', '.join(r)}")
            info(self, "Signatures à jour", f"{len(r)} fichier(s) installé(s) : " + ", ".join(r))
        self.app.refresh_all()

    def _export_pack(self):
        d = QFileDialog.getExistingDirectory(self, "Où enregistrer le pack (ex. clé USB) ?")
        if d:
            self._pack_job(lambda progress: packs.export(d, self.app.clamav.db_dir, progress),
                           lambda r: info(self, "Export impossible", str(r)) if isinstance(r, Exception) else
                           info(self, "Pack exporté", f"{r}\n\nBranchez cette clé sur l'autre PC : Malryx proposera l'installation."))

    def _clam_test(self):
        cl = self.app.clamav
        if not self.app.settings["clamav"]:
            info(self, "ClamAV", "Le moteur ClamAV est désactivé : activez-le avec l'interrupteur ci-dessus."); return
        self.clam_test_btn.setEnabled(False); self.clam_test_btn.setText("Test en cours…")

        def done(rep):
            self.clam_test_btn.setEnabled(True); self.clam_test_btn.setText("Tester ClamAV")
            if isinstance(rep, Exception):
                rep = {"ok": False, "erreur": f"{type(rep).__name__}: {rep}"}
            if rep.get("ok"):
                head = f"✔ ClamAV fonctionne : le fichier de test EICAR est détecté ({rep.get('test EICAR (en mémoire)')})."
            elif cl.state == "chargement":
                head = "ClamAV charge encore ses signatures : relancez le test dans une minute."
            else:
                head = "✖ ClamAV ne fonctionne pas.\nConseil : " + cl.advice()
            ReportDialog(self, "Test de ClamAV", head, rep).exec()
            self.on_show()
        w = FuncWorker(cl.report)
        w.result.connect(done)
        self._ctw = w; w.start()

    def _clam_restart(self):
        if not self.app.settings["clamav"]:
            info(self, "ClamAV", "Le moteur ClamAV est désactivé : activez-le avec l'interrupteur ci-dessus."); return
        self.app.restart_clamav()
        self.on_show()

    def _vt_test(self):
        if self.app.settings["offline"]:
            info(self, "VirusTotal", "Malryx est hors ligne : connectez-vous à un Wi-Fi pour tester VirusTotal."); return
        self._vt_key()
        self.app.engine.forget_vt()             # sinon l'ancienne réponse serait affichée, même avec une clé fausse
        self.vt_btn.setEnabled(False)
        w = FuncWorker(self.app.engine.vt_lookup, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
        w.result.connect(lambda r: (self.vt_btn.setEnabled(True), info(
            self, "VirusTotal", f"Connexion réussie : le fichier de test EICAR est détecté par {r[0]} moteurs."
            if isinstance(r, tuple) else "Échec : vérifiez la clé et la connexion Internet.")))
        self._vtw = w; w.start()

    def _import(self):
        f, _ = QFileDialog.getOpenFileName(self, "Liste de hashes SHA-256", "", "Listes (*.txt *.csv);;Tous (*)")
        if not f:
            return
        self.hash_btn.setEnabled(False)

        def done(r):
            self.hash_btn.setEnabled(True)
            self.on_show()
            info(self, "Signatures", f"Import impossible : {r}" if isinstance(r, Exception) else
                 f"{r} nouvelle(s) signature(s) importée(s)." if r else
                 "Aucune nouvelle signature : ce fichier ne contient pas d'empreinte SHA-256, ou elles sont déjà connues.")
        self._hw = FuncWorker(self.app.engine.add_hashes_from_file, f)
        self._hw.result.connect(done); self._hw.start()

    def _reload(self):
        e = self.app.engine
        self.reload_btn.setEnabled(False); self.reload_btn.setText("Chargement…")

        def work():                                     # quelques secondes, le temps de compiler les règles
            e.reload()
            return e.rules_ready.wait(120)

        def done(_):
            self.reload_btn.setEnabled(True); self.reload_btn.setText("Recharger les règles")
            self.on_show()
            info(self, "Règles", f"{e.rule_count} règles YARA et {len(e.bad_hashes)} signatures chargées."
                 + ("" if not e.bad_rules else "\n\nRègle(s) ignorée(s) car invalides :\n" + "\n".join(f"• {x}" for x in e.bad_rules[:5])))
        self._rw = FuncWorker(work)
        self._rw.result.connect(done); self._rw.start()

    def on_show(self):
        ver = appupdate.newer(self.app.settings)
        self.new_ver.setVisible(bool(ver))
        self.new_txt.setText(f"Malryx {ver} est disponible (vous utilisez la version {VERSION})")
        if winsys.IS_WIN:       # l'installateur et le Gestionnaire des tâches changent aussi ces deux réglages
            self.auto_tg.setChecked(bool(winsys.autostart_command()))
            self.menu_tg.setChecked(bool(winsys.explorer_command()))
        n = known.count()
        self.mem_info.setText(f"{n:,} fichier(s) retenu(s)".replace(",", " ") if n else "Aucun fichier retenu pour l'instant.")
        self.forget_btn.setEnabled(n > 0)
        net = self.app.netmon.state
        if net.get("online"):
            self.net_state.setText(f"● En ligne – {net['reason']}"); self.net_state.setStyleSheet(f"color:{C['ok']};font-weight:600")
        else:
            self.net_state.setText(f"● Hors ligne – {net.get('reason', '')}"); self.net_state.setStyleSheet(f"color:{C['muted']};font-weight:600")
        busy = getattr(self, "_pw", None) is not None and self._pw.isRunning()
        self.upd_now.setEnabled(bool(net.get("online")) and not self.app.updating() and not busy)
        self.upd_now.setToolTip("" if net.get("online") else "Disponible uniquement en ligne (Wi-Fi). Hors ligne : importez un pack.")
        age, dt = packs.age_days(), packs.installed_date()
        if dt is None:
            self.sig_age.setText("Signatures : version d'origine de l'application"); col = C["muted"]
        else:
            self.sig_age.setText(f"Signatures du {dt:%d/%m/%Y} ({f'il y a {age} jour(s)' if age else 'aujourd’hui'})" +
                                 (" – pensez à importer un pack récent" if age > 30 else ""))
            col = C["ok"] if age <= 7 else C["warn"] if age <= 30 else C["bad"]
        self.sig_age.setStyleSheet(f"color:{col}")
        cl = self.app.clamav
        st = self.app.engine.status()
        hdb = self.app.engine.hashdb
        if not self.app.settings["clamav"]:
            st_txt, st_col = "● ClamAV désactivé", C["muted"]
        else:
            st_txt = "● " + cl.status_text()
            st_col = {"prêt": C["ok"], "chargement": C["warn"]}.get(cl.state, C["bad"] if cl.state in ("erreur", "indisponible") else C["muted"])
            if cl.state in ("erreur", "indisponible"):
                st_txt += "\n" + cl.advice()
        self.clam_state.setText(st_txt); self.clam_state.setStyleSheet(f"color:{st_col};font-weight:600")
        self.clam_restart_btn.setEnabled(not cl.busy)
        self.clam_info.setText(f"Bases ClamAV : {cl.db_info()}" + ("" if cl.clamd else " (moteur non embarqué)") +
                               f"\nBase Malryx : {len(hdb):,} hashes".replace(",", " ") +
                               (f" (du {hdb.date:%d/%m/%Y})" if hdb.date else "") + f" · {st['yara']} règles YARA")
        self.sig_info.setText(f"{len(self.app.engine.bad_hashes)} signatures · {self.app.engine.rule_count} règles YARA · "
                              f"fichier perso : {user_hashes_file()}")
        admin = winsys.is_admin()
        self.adm.setText("Malryx fonctionne avec les droits administrateur." if admin else
                         "Malryx fonctionne en utilisateur standard : Windows vous demande l'autorisation quand une action en a besoin. "
                         "En administrateur, l'analyse de la mémoire et des dossiers système va plus loin.")
        self.adm_btn.setVisible(not admin and winsys.IS_WIN)
        self.day.setEnabled(self.app.settings["schedule"]["freq"] == "hebdomadaire")
        eg = self.app.execguard
        if eg.kernel:
            self.drv.setText("● Pilote connecté : blocage avant exécution actif."); self.drv.setStyleSheet(f"color:{C['ok']}")
        else:
            loaded = KernelClient.driver_loaded()
            self.drv.setText("● Pilote chargé, mais Malryx doit être lancé en administrateur pour s'y connecter." if loaded
                             else "● Pilote non installé : la protection à l'exécution fonctionne par surveillance des processus.")
            self.drv.setStyleSheet(f"color:{C['warn'] if loaded else C['muted']}")
        self.drv_inst.setVisible(winsys.IS_WIN); self.drv_uninst.setVisible(winsys.IS_WIN)

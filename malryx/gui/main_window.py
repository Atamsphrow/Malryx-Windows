"""Fenêtre principale de Malryx : navigation, zone de notification, événements temps réel, planificateur."""
import os
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

from PySide6.QtCore import QEvent, QLockFile, QObject, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QLinearGradient
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (QAbstractSpinBox, QApplication, QButtonGroup, QComboBox, QFrame, QHBoxLayout, QMainWindow, QMenu,
                               QPushButton, QStackedWidget, QSystemTrayIcon, QVBoxLayout, QWidget)

from .. import appupdate, crashlog, history, paths, winsys
from ..android import Adb
from ..clamav import ClamAV
from ..engine import MALWARE, SUSPECT, Engine
from ..execguard import ExecGuard
from ..paths import APP_NAME, VERSION, data_dir
from ..ransomware import RansomwareShield
from ..realtime import RealTimeProtection
from ..settings import Settings, clock, when
from .common import ErrorPage, RansomwareDialog, choose, info, scrolled
from .pages_dashboard import DashboardPage
from .pages_devices import DevicesPage
from .pages_history import HistoryPage
from .pages_protection import ProtectionPage
from .pages_scan import ScanPage
from .pages_settings import SettingsPage
from .pages_cleanup import CleanupPage
from .pages_pcscan import PcScanPage
from .pages_performance import PerformancePage
from .pages_privacy import PrivacyPage
from ..performance import SleepManager
from ..privacy import DeviceMonitor
from ..network import NetworkMonitor
from .pages_tools import ToolsPage
from .theme import C, icon
from .widgets import StatusDot, label
from .workers import FuncWorker, TaskWorker, stop_all

SERVER = f"Malryx-{os.environ.get('USERNAME', os.environ.get('USER', 'u'))}"
NAV = [("dashboard", "home", "Tableau de bord"), ("scan", "search", "Analyse"), ("protection", "shield-check", "Protection"),
       ("devices", "phone", "Appareils"), ("cleanup", "trash", "Nettoyage"), ("performance", "zap", "Performances"),
       ("privacy", "eye", "Confidentialité"), ("history", "box", "Historique"), ("tools", "cpu", "Outils"),
       ("settings", "sliders", "Réglages")]


def app_icon(color=C["accent"], size=256):
    """Logo Malryx : bouclier en dégradé avec un « M » stylisé."""
    pm = QPixmap(size, size); pm.fill(Qt.transparent)
    p = QPainter(pm); p.setRenderHint(QPainter.Antialiasing)
    s = size / 24.0
    path = QPainterPath()
    path.moveTo(12 * s, 1.5 * s); path.lineTo(21 * s, 5 * s); path.lineTo(21 * s, 11.5 * s)
    path.cubicTo(21 * s, 17.5 * s, 17 * s, 21 * s, 12 * s, 22.7 * s)
    path.cubicTo(7 * s, 21 * s, 3 * s, 17.5 * s, 3 * s, 11.5 * s)
    path.lineTo(3 * s, 5 * s); path.closeSubpath()
    g = QLinearGradient(0, 0, size, size)
    base = QColor(color)
    g.setColorAt(0, base.lighter(130)); g.setColorAt(1, base.darker(140))
    p.setPen(Qt.NoPen); p.setBrush(g); p.drawPath(path)
    pen = QPen(QColor("white"), 2.3 * s, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen); p.setBrush(Qt.NoBrush)
    m = QPainterPath()
    m.moveTo(7.6 * s, 15.5 * s); m.lineTo(7.6 * s, 8.3 * s); m.lineTo(12 * s, 12.8 * s)
    m.lineTo(16.4 * s, 8.3 * s); m.lineTo(16.4 * s, 15.5 * s)
    p.drawPath(m)
    p.end()
    return pm


class Bridge(QObject):
    event = Signal(str, object)


class WheelGuard(QObject):
    """La molette fait défiler la page : elle ne change plus un réglage parce que la souris passait au-dessus."""
    def watch(self, root):
        for w in root.findChildren(QComboBox) + root.findChildren(QAbstractSpinBox):
            w.setFocusPolicy(Qt.StrongFocus)            # par défaut, la molette suffit à les activer
            w.installEventFilter(self)

    def eventFilter(self, w, e):
        if e.type() == QEvent.Wheel and not w.hasFocus():
            e.ignore()                                  # transmise à la page
            return True
        return False


class MainWindow(QMainWindow):
    def __init__(self, start_minimized=False, scan_paths=None):
        super().__init__()
        self.settings = Settings()
        self.bridge = Bridge()
        self.bridge.event.connect(self._on_event)
        self.clamav = ClamAV(log=lambda m: self.bridge.event.emit("log", m))
        self.engine = Engine(self.settings, self.clamav, log=lambda m: self.bridge.event.emit("log", m))
        self.ransomware = RansomwareShield(self.settings, lambda k, d: self.bridge.event.emit(k, d))
        self.adb = None
        self.rtp = RealTimeProtection(self.engine, self.settings, lambda k, d: self.bridge.event.emit(k, d),
                                      android=None, ransomware=self.ransomware)
        self.execguard = ExecGuard(self.engine, self.settings, lambda k, d: self.bridge.event.emit(k, d))
        self.sleep_mgr = SleepManager(self.settings, lambda k, d: self.bridge.event.emit(k, d))
        self.devmon = DeviceMonitor(self.settings, lambda k, d: self.bridge.event.emit(k, d))
        self.netmon = NetworkMonitor(self.settings, lambda k, d: self.bridge.event.emit(k, d))
        self.threats = history.OpenThreats(self.settings)
        self.audit_score = None
        self.android_devices, self.usb_drives = [], []
        self._clam_sigs = 0
        self._quitting = self._cleaned = False
        self._tray_hint = False
        self._ready = False
        self._inited = self._audited = self._watched = False
        self._minutes = 0
        self._told, self._tray_color, self._click_page = [], None, "history"
        self._asked = []                # fichiers demandés depuis l'Explorateur, pas encore analysés
        self._ask_timer = QTimer(self); self._ask_timer.setSingleShot(True); self._ask_timer.timeout.connect(self._scan_asked)
        self._uw = None
        self.page_errors = {}

        self.setWindowTitle(f"{APP_NAME} – Sécurité")
        self.setWindowIcon(QIcon(app_icon()))
        self.resize(1320, 860)
        self._fit_screen()
        self._build()
        self._tray()
        self._single_instance()

        if self.settings["realtime_until"]:             # simple pause : un redémarrage y met fin
            self.settings.data["realtime_until"] = None
            self.settings["realtime"] = True
        if self.settings["realtime"]:
            self._safe("protection en temps réel", self.rtp.start)
            if self.settings["exec_guard"] or self.settings["behavior_guard"]:
                self._safe("protection à l'exécution", self.execguard.start)
        self._safe("mode veille", self.sleep_mgr.start)
        self._safe("surveillance webcam/micro", self.devmon.start)
        self._safe("surveillance réseau", self.netmon.start)
        self._init_worker = FuncWorker(self._background_init)
        self._init_worker.result.connect(self._init_done)
        self._init_worker.start()

        self.timer = QTimer(self); self.timer.timeout.connect(self._tick); self.timer.start(3000)
        self.sched = QTimer(self); self.sched.timeout.connect(self._minute); self.sched.start(60_000)
        self.log(f"Malryx {VERSION} démarré" + (" (administrateur)" if winsys.is_admin() else ""))
        if scan_paths:
            self.ask_scan(scan_paths)
        self._ready = True
        if not start_minimized:
            self.show()

    def _safe(self, what, fn, *args):
        """Démarre un composant sans jamais empêcher l'ouverture de Malryx s'il échoue."""
        try:
            return fn(*args)
        except Exception:
            path, _ = crashlog.write_report(*sys.exc_info(), context=f"Démarrage de « {what} » impossible")
            self.log(f"[ERREUR] {what} : voir {path}")
            return None

    # ------------------------------------------------------------------ UI
    def _build(self):
        root = QWidget(); root.setObjectName("Root")
        h = QHBoxLayout(root); h.setContentsMargins(0, 0, 0, 0); h.setSpacing(0)
        side = QFrame(); side.setObjectName("Sidebar")
        sv = QVBoxLayout(side); sv.setContentsMargins(16, 20, 16, 18); sv.setSpacing(4)
        brand = QHBoxLayout()
        logo = label(); logo.setPixmap(app_icon(size=80).scaled(38, 38, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        brand.addWidget(logo)
        bv = QVBoxLayout(); bv.setSpacing(0)
        bv.addWidget(label("Malryx", "Brand")); bv.addWidget(label("Anti-Malware", "BrandSub"))
        brand.addLayout(bv); brand.addStretch()
        sv.addLayout(brand); sv.addSpacing(22)
        self.nav = {}
        grp = QButtonGroup(self); grp.setExclusive(True)
        for key, ic, text in NAV:
            b = QPushButton(f"   {text}"); b.setObjectName("Nav"); b.setCheckable(True)
            b.setIcon(icon(ic, C["muted"], 19)); b.setIconSize(QSize(19, 19)); b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _=False, k=key: self.go(k))
            grp.addButton(b); sv.addWidget(b); self.nav[key] = b
        sv.addStretch()
        st = QFrame(); st.setObjectName("Card")
        sl = QHBoxLayout(st); sl.setContentsMargins(12, 10, 12, 10)
        self.side_dot = StatusDot(C["ok"]); sl.addWidget(self.side_dot)
        tv = QVBoxLayout(); tv.setSpacing(0)
        self.side_state = label("Protégé"); self.side_state.setStyleSheet("font-weight:700")
        self.side_sub = label("Temps réel actif", muted=True, wrap=True)
        tv.addWidget(self.side_state); tv.addWidget(self.side_sub)
        sl.addLayout(tv, 1)
        sv.addWidget(st)
        sv.addWidget(label(f"Version {VERSION}", muted=True))
        side = scrolled(side); side.setFixedWidth(232); side.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        h.addWidget(side)

        self.stack = QStackedWidget()
        classes = {
            "dashboard": DashboardPage, "scan": ScanPage, "protection": ProtectionPage, "devices": DevicesPage,
            "history": HistoryPage, "tools": ToolsPage, "settings": SettingsPage, "cleanup": CleanupPage,
            "performance": PerformancePage, "privacy": PrivacyPage, "pcscan": PcScanPage,
        }
        titles = {k: t for k, _, t in NAV}
        self.pages = {}
        for key, cls in classes.items():
            try:
                self.pages[key] = cls(self)
            except Exception:
                # une page défaillante ne doit jamais empêcher Malryx de démarrer
                import traceback
                path, text = crashlog.write_report(*sys.exc_info(), context=f"Page « {titles.get(key, key)} »")
                self.page_errors[key] = traceback.format_exc()
                self.pages[key] = ErrorPage(self, titles.get(key, key), text, path)
        for k in self.pages:
            self.stack.addWidget(self.pages[k])
        h.addWidget(self.stack, 1)
        self.setCentralWidget(root)
        self.wheel = WheelGuard(self); self.wheel.watch(self.stack)
        self.go("dashboard")

    @property
    def pending_threats(self):
        return len(self.threats)

    def close_threats(self, results, treated=False):
        """Menaces neutralisées (treated) ou autorisées. Peut être appelé depuis un autre fil."""
        self.threats.close(results, treated)

    def go(self, key):
        nav_key = key if key in self.nav else "dashboard"
        self.nav[nav_key].setChecked(True)
        for k, (b) in self.nav.items():
            b.setIcon(icon(dict((a, i) for a, i, _ in NAV)[k], C["text"] if k == nav_key else C["muted"], 19))
        page = self.pages[key]
        self.stack.setCurrentWidget(page)
        try:
            page.on_show()
        except Exception:
            path, _ = crashlog.write_report(*sys.exc_info(), context=f"Affichage de la page « {key} »")
            self.log(f"[ERREUR] page {key} : voir {path}")
        if self._ready and (self.isHidden() or self.isMinimized()):
            self.show_window()

    def show_window(self):
        """Au premier plan, sans perdre l'affichage agrandi."""
        self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.show(); self.raise_(); self.activateWindow()

    def _fit_screen(self, screen=None):
        """Petit portable, ou affichage de Windows agrandi à 150 % : la fenêtre dépassait, et les boutons du bas étaient hors de l'écran."""
        area = (screen or self.screen()).availableGeometry()
        w, h = area.width() - 16, area.height() - 48        # place des bords et de la barre de titre
        self.setMinimumSize(min(1080, w), min(640, h))
        if self.isMaximized():
            return
        w, h = min(self.width(), w), min(self.height(), h)
        self.resize(w, h)
        if screen is None:                  # à l'ouverture seulement : pas quand on la déplace d'un écran à l'autre
            self.move(area.x() + (area.width() - w) // 2, area.y() + max(0, (area.height() - h - 40) // 2))

    def showEvent(self, e):
        super().showEvent(e)
        if not self._watched:
            self._watched = True
            self.windowHandle().screenChanged.connect(self._fit_screen)
        self._tick()
        self._first_audit()

    def _first_audit(self):
        """Score de sécurité : calculé à la première ouverture, pas pendant le démarrage de Windows (PowerShell est lent)."""
        if self._inited and self.isVisible() and not self._audited:
            self._audited = True
            QTimer.singleShot(4000, self.pages["tools"].run_audit)

    # ------------------------------------------------------------------ zone de notification
    def _tray(self):
        self.tray = QSystemTrayIcon(QIcon(app_icon()), self)
        self.tray.setToolTip("Malryx – protection active")
        m = QMenu()
        m.addAction(QAction("Ouvrir Malryx", self, triggered=self.show_window))
        m.addAction(QAction("Analyser mon PC", self, triggered=lambda: self.pages["pcscan"].start()))
        m.addAction(QAction("Analyse rapide", self, triggered=lambda: self.start_scan("rapide")))
        m.addSeparator()
        self.tray_rt = QAction("Protection en temps réel", self, checkable=True, triggered=self.set_realtime)
        self.tray_rt.setChecked(self.settings["realtime"])
        m.addAction(self.tray_rt)
        m.addSeparator()
        m.addAction(QAction("Quitter Malryx", self, triggered=self.quit))
        self.tray.setContextMenu(m)
        self.tray.activated.connect(lambda r: self.show_window() if r in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick) else None)
        self.tray.messageClicked.connect(self._clicked)
        self.tray.show()

    def _clicked(self):
        if self._click_page == "threats":
            self.show_threats()
        else:
            self.go(self._click_page)
        self.show_window()

    def tray_status(self, text):
        self.tray.setToolTip(f"Malryx – {text}")

    def notify(self, title, msg, critical=False, page="history"):
        """page : celle qui s'ouvre en cliquant sur la notification. Rien pendant un jeu ou un film, sauf danger."""
        if critical or self.settings["notifications"] and not winsys.user_busy():
            self._click_page = page
            self.tray.showMessage(title, msg, QSystemTrayIcon.Critical if critical else QSystemTrayIcon.Information, 7000)

    def _alert(self, title, msg, critical=True, page="history"):
        """Détection : au plus trois notifications par quart de minute. Windows les affiche une par une, 7 s chacune : une
        archive de 200 malwares décompressée en remplirait l'écran pendant vingt minutes."""
        now = time.monotonic()
        self._told = [t for t in self._told if now - t < 15] + [now]
        if len(self._told) <= 3:
            self.notify(title, msg, critical, page)
        elif len(self._told) == 4:
            self.notify("Plusieurs détections", "D'autres éléments viennent d'être trouvés : cliquez pour les voir.", critical)

    # ------------------------------------------------------------------ instance unique
    def _single_instance(self):
        self.server, self._calls = QLocalServer(self), {}
        # même utilisateur seulement ; et si Malryx est administrateur, l'Explorateur (qui ne l'est pas) peut encore lui parler
        self.server.setSocketOptions(QLocalServer.UserAccessOption)
        self.server.newConnection.connect(self._remote)
        self._listen()

    def _listen(self):
        QLocalServer.removeServer(SERVER)
        self.server.listen(SERVER)

    def _remote(self):
        """Demandes d'un autre Malryx, lues sans bloquer la fenêtre. Une demande est complète quand l'autre raccroche."""
        while c := self.server.nextPendingConnection():
            self._calls[c] = b""
            c.readyRead.connect(lambda c=c: self._hear(c))
            c.disconnected.connect(lambda c=c: self._hang_up(c))
            self._hear(c)
            if c.state() == QLocalSocket.LocalSocketState.UnconnectedState:
                self._hang_up(c)

    def _hear(self, c):
        if c in self._calls:
            self._calls[c] += bytes(c.readAll())

    def _hang_up(self, c):
        self._hear(c)
        data = self._calls.pop(c, None)
        if data is None:                # déjà traitée
            return
        c.deleteLater()
        msg = data.decode("utf-8", "ignore")
        if msg.startswith("scan\t"):
            self.ask_scan([p for p in msg.split("\t")[1:] if p])
        elif msg == "quit":          # désinstallation : fermeture propre (réveille les applications endormies)
            QTimer.singleShot(0, self.quit)
        elif msg == "show":
            self.show_window()

    def ask_scan(self, paths_):
        """Clic droit → « Analyser avec Malryx » : l'Explorateur envoie un message par fichier choisi, regroupés ici."""
        self._asked += [p for p in paths_ if p not in self._asked]
        self._ask_timer.start(400)

    def _scan_asked(self):
        page = self.pages["scan"]
        if not self._asked:
            return
        if page.running():
            self.notify("Analyse en cours", f"{len(self._asked)} élément(s) seront analysés juste après.", page="scan")
            return                      # after_scan() reprendra la demande
        asked, self._asked = self._asked, []
        self.start_scan("personnalisée", asked)

    # ------------------------------------------------------------------ initialisation en arrière-plan
    def _background_init(self):
        try:
            self.clamav._kill_stale()       # un clamd orphelin verrouillerait ses DLL pendant la mise à jour
        except Exception:
            pass
        try:
            paths.install_vendor(progress=lambda m: self.bridge.event.emit("log", m))   # bases embarquées → AppData
        except Exception:
            crashlog.write_report(*sys.exc_info(), context="Installation des composants embarqués")
        self.engine.reload()
        try:
            self._repair_commands()
        except OSError:
            pass
        adb = None
        try:
            adb = Adb()
        except RuntimeError:
            pass
        self._clam_sigs = self._count_clam_sigs()
        if self.settings["clamav"]:
            # chargement en arrière-plan (jusqu'à plusieurs minutes sur un vieux PC) : le reste démarre tout de suite
            self.clamav.start_async(on_done=self._clam_finished)
        return adb

    def _repair_commands(self):
        """Malryx.exe déplacé dans un autre dossier : le démarrage automatique et le clic droit visaient encore l'ancien."""
        if not (paths.FROZEN and winsys.IS_WIN):
            return
        for read, write in ((winsys.autostart_command, lambda: winsys.set_autostart(True, *self._self_command())),
                            (winsys.explorer_command, lambda: winsys.set_explorer_menu(True, self._menu_command()))):
            cmd = read() or ""
            if cmd.startswith('"') and not os.path.exists(cmd.split('"')[1]):
                write()

    def _count_clam_sigs(self):
        sigs = 0
        for f in self.clamav.db_dir.glob("*.c[vl]d"):
            try:
                with open(f, "rb") as fh:
                    head = fh.read(512).decode("ascii", "ignore").split(":")
                sigs += int(head[3])
            except (OSError, ValueError, IndexError):
                continue
        return sigs

    def _clam_finished(self, ok):
        """Appelé depuis le thread de ClamAV : on repasse par le signal pour toucher à l'interface."""
        self.bridge.event.emit("clamav", {"ok": ok})

    def _clam_watchdog(self):
        if self.settings["clamav"]:
            try:
                self.clamav.ensure_running(self._clam_finished)
            except Exception:
                crashlog.write_report(*sys.exc_info(), context="Surveillance de ClamAV")

    def _init_done(self, adb):
        if isinstance(adb, Adb):
            self.adb = adb
            self.rtp.android = adb
        self._inited = True
        self.refresh_all()
        self._maybe_auto_update()
        self._first_audit()

    def _minute(self):
        self._minutes += 1
        self._end_pause()
        self._clam_watchdog()
        self._check_schedule()
        if self._minutes % 10 == 0:
            self.engine.save_known()        # programmes déjà vérifiés : gardés même si le PC s'éteint brutalement
        if self._minutes % 60 == 0:
            self._maybe_auto_update()       # Malryx peut rester ouvert plusieurs jours

    def _maybe_auto_update(self):
        """Mises à jour automatiques : seulement si une connexion autorisée (Wi-Fi) est disponible, une fois par jour."""
        if self.settings["offline"] or not self.settings["update_auto"]:
            return
        if appupdate.due(self.settings):
            self.check_app_update()
        last = when(self.settings["stats"].get("last_update"))
        tried = getattr(self, "_update_tried", None)        # serveurs injoignables : pas d'essai à chaque reconnexion
        if (last is None or datetime.now() - last > timedelta(hours=24)) and (tried is None or time.monotonic() - tried > 3600):
            self._update_tried = time.monotonic()
            self.log("Connexion autorisée détectée : mise à jour automatique des signatures")
            self.update_signatures(auto=True)

    # ------------------------------------------------------------------ nouvelle version de Malryx
    def check_app_update(self, done=None):
        """Faux si une recherche est déjà en cours. `done` : demandée par l'utilisateur, qui verra la réponse à l'écran."""
        if getattr(self, "_vw", None) and self._vw.isRunning():
            return False
        self._vw = FuncWorker(appupdate.check, self.settings)
        self._vw.result.connect(lambda r: (self._app_checked(r, quiet=bool(done)), done and done(r)))
        self._vw.start()
        return True

    def _app_checked(self, version, quiet=False):
        if isinstance(version, Exception):
            self.log(f"Recherche d'une nouvelle version de Malryx : {version}")
        elif version and self.settings["app_update"].get("told") != version:
            self.settings["app_update"] = {**self.settings["app_update"], "told": version}      # une seule fois par version
            if not quiet:
                self.notify(f"Malryx {version} est disponible", "Cliquez pour ouvrir les Réglages et la télécharger.", page="settings")
            self.pages["dashboard"].add_activity(f"Nouvelle version de Malryx disponible : {version}")
        self.refresh_all()

    def clam_sig_count(self):
        return self._clam_sigs if self.clamav.ready else 0

    # ------------------------------------------------------------------ actions globales
    def log(self, msg):
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {msg}"
        try:
            with open(data_dir("malryx.log"), "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def start_scan(self, mode, paths_=(), show=True):
        self.pages["scan"].start(mode, list(paths_), show)

    def show_threats(self):
        """Menaces en attente, avec leurs boutons de traitement."""
        self.go("scan")
        self.pages["scan"].show_results("Menaces à traiter", self.threats.list())

    PAUSES = [("15 minutes", 15), ("1 heure", 60), ("Jusqu'au prochain démarrage", 60 * 24 * 3650), ("Sans limite", None)]

    def set_realtime(self, v):
        v, until = bool(v), None
        if not v:
            i = choose(self, "Désactiver la protection", "Votre ordinateur ne sera plus protégé en temps réel.\n"
                       "Pendant combien de temps ?", [t for t, _ in self.PAUSES], danger=True)
            if i is None:
                v = True
            elif self.PAUSES[i][1]:         # la protection revient toute seule : un oubli laissait le PC sans défense
                until = (datetime.now() + timedelta(minutes=self.PAUSES[i][1])).isoformat(timespec="seconds")
        if v != self.settings["realtime"] or v != self.rtp.running:
            self.settings.data["realtime_until"] = until
            self.settings["realtime"] = v
            if v:
                self._safe("protection en temps réel", self.rtp.start)
                if self.settings["exec_guard"] or self.settings["behavior_guard"]:
                    self._safe("protection à l'exécution", self.execguard.start)
            else:
                self.rtp.stop()
                self.execguard.stop()
                self.ransomware.remove()
            self.log(f"Protection en temps réel {'activée' if v else 'désactivée'}" + (f" jusqu'au {until}" if until else ""))
        self.tray_rt.setChecked(v)
        self.refresh_all()
        if self.stack.currentWidget() is self.pages["protection"]:
            self.pages["protection"].on_show()

    def _end_pause(self):
        until = when(self.settings["realtime_until"])
        if until and datetime.now() >= until and not self.settings["realtime"]:
            self.set_realtime(True)
            self.notify("Protection réactivée", "La pause demandée est terminée : votre ordinateur est de nouveau protégé.", page="protection")

    def set_clamav(self, v):
        if v:
            self.clamav.start_async(on_done=self._clam_finished)
        else:                       # l'arrêt peut prendre 10 secondes
            self._cw = FuncWorker(self.clamav.stop)
            self._cw.result.connect(lambda _: (self.engine.forget(), self.pages["settings"].on_show(), self.refresh_all()))
            self._cw.start()
        self.refresh_all()

    def restart_clamav(self):
        self._clam_warned = False
        self.clamav.start_async(on_done=self._clam_finished)
        self.refresh_all()

    def updating(self):
        return bool(self._uw and self._uw.isRunning())

    def update_signatures(self, *_, auto=False):
        """Chaîne de mise à jour : ClamAV officiel → miroir Malryx (GitHub) → DNS-over-HTTPS si besoin.
        Hors ligne : propose d'importer un pack de signatures (clé USB)."""
        from .. import sigupdate
        sp = self.pages["settings"]
        if self.updating():
            return
        if self.settings["offline"]:
            sp.import_pack()
            return
        for b in (sp.upd_btn, sp.upd_now):
            b.setEnabled(False)
        sp.upd_btn.setText("Mise à jour…")
        self.log("Mise à jour des signatures…")

        def work(progress):
            ok, summary = sigupdate.update_all(self.clamav, self.settings, progress)
            if self.settings["clamav"] and self.clamav.has_db():
                self.clamav.reload_or_start()
            self.engine.reload()
            return ok, summary
        self._uw = TaskWorker(work)
        self._uw.progress.connect(lambda m: sp.clam_info.setText(m[:160]))
        self._uw.result.connect(lambda r: self._updated(r, auto))
        self._uw.start()

    def _updated(self, r, auto=False):
        sp = self.pages["settings"]
        for b in (sp.upd_btn, sp.upd_now):
            b.setEnabled(True)
        sp.upd_btn.setText("Mettre à jour")
        if isinstance(r, Exception):
            r = (False, str(r))
        ok, summary = r
        self._clam_sigs = self._count_clam_sigs()
        self.log(f"Mise à jour des signatures : {'réussie' if ok else 'échec'} – {summary}")
        if ok:
            self.settings.data["stats"]["last_update"] = datetime.now().isoformat(timespec="minutes"); self.settings.save()
        if not auto:            # la mise à jour quotidienne reste silencieuse
            self.notify(*(("Signatures à jour", summary[:200]) if ok else
                          ("Mise à jour impossible", (summary or "Vérifiez la connexion Internet.")[:200])), page="settings")
        sp.on_show()
        self.refresh_all()

    def set_autostart(self, v):
        """Faux si Windows a refusé : l'interrupteur revient alors à sa place."""
        try:
            winsys.set_autostart(v, *self._self_command())
            return True
        except OSError as e:
            info(self, "Démarrage", str(e))
            return False

    def _self_command(self):
        if paths.FROZEN:
            return sys.executable, "--minimized"
        main = Path(__file__).resolve().parents[2] / "main.py"
        exe = Path(sys.executable).with_name("pythonw.exe")
        return str(exe if exe.exists() else sys.executable), f'"{main}" --minimized'

    def _menu_command(self):
        exe, args = self._self_command()
        return f'"{exe}"' if paths.FROZEN else f'"{exe}" {args.replace(" --minimized", "")}'

    def set_explorer_menu(self, v):
        try:
            winsys.set_explorer_menu(v, self._menu_command())
            return True
        except OSError as e:
            info(self, "Menu contextuel", str(e))
            return False

    def relaunch_admin(self):
        """Faux si l'utilisateur refuse la demande de Windows : Malryx reste alors ouvert, protection comprise."""
        exe, args = self._self_command()
        self.server.close()             # le nouveau Malryx attend la fermeture de celui-ci au lieu de lui passer la main
        if not winsys.relaunch_as_admin(exe, args.replace("--minimized", "").strip()):
            self._listen()
            return False
        self.quit()
        return True

    def after_scan(self, s):
        what = f"Analyse {s['mode']}"
        if s["malware"]:
            self.notify(f"{what} terminée", f"{s['malware']} menace(s) détectée(s). Cliquez pour les traiter.", True, page="threats")
        elif not s["cancelled"] and s["count"]:
            self.notify(f"{what} terminée", (f"Aucune menace · {s['suspect']} élément(s) suspect(s)" if s["suspect"] else
                                             f"Aucune menace · {s['count']} éléments analysés."), page="scan")
        self.pages["dashboard"].add_activity(f"{what}{' (arrêtée)' if s['cancelled'] else ''} : {s['malware']} menace(s), "
                                             f"{s['count']} éléments", "bad" if s["malware"] else "ok")
        self.tray_status("protection active")
        self.refresh_all()
        if self._asked:
            if s["malware"] or s["suspect"]:        # ne pas remplacer les résultats que l'utilisateur doit encore traiter
                self.pages["scan"].add_paths(self._asked)
                self._asked = []
            else:
                self._ask_timer.start(400)

    def refresh_all(self):
        self.threats.refresh()
        self._tick()
        if self.stack.currentWidget() is not self.pages["dashboard"]:       # sinon _tick() vient de le faire
            self.pages["dashboard"].refresh()

    def _tick(self):
        try:
            self._tick_impl()
        except Exception:
            if not getattr(self, "_tick_failed", False):   # une seule fois, pas toutes les 3 s
                self._tick_failed = True
                crashlog.write_report(*sys.exc_info(), context="Mise à jour de l'état (barre latérale)")

    def _tick_impl(self):
        s = self.settings
        on = s["realtime"] and self.rtp.running
        col = C["bad"] if self.pending_threats else C["ok"] if on else C["warn"]
        self.side_dot.setColor(col)
        self.side_state.setText("Menaces à traiter" if self.pending_threats else "Protégé" if on else "Non protégé")
        net = self.netmon.state
        nets = ("En ligne · " + (f"Wi-Fi {net['ssid']}" if net.get("ssid") else "connecté")) if net.get("online") else "Hors ligne"
        self.side_sub.setText(("Temps réel actif" if on else "Temps réel désactivé") + f"\n{nets}")
        self.side_sub.setToolTip(net.get("reason", ""))
        tray = C["bad"] if self.pending_threats else C["accent"] if on else C["muted"]
        if tray != self._tray_color:            # seulement si elle change : l'icône était redessinée 28 000 fois par jour
            self._tray_color = tray
            self.tray.setIcon(QIcon(app_icon(tray, 64)))
        if self.isVisible() and not self.isMinimized() and self.stack.currentWidget() is self.pages["dashboard"]:
            self.pages["dashboard"].refresh()

    # ------------------------------------------------------------------ planificateur
    def _check_schedule(self):
        sc = self.settings["schedule"]
        if not sc.get("enabled") or self.pages["scan"].running():
            return
        now, last = datetime.now(), when(sc.get("last"))
        if last is None or last > now:          # tout premier lancement : attendre le prochain rendez-vous
            self.settings["schedule"] = {**sc, "last": now.isoformat(timespec="minutes")}
            return
        h, m = clock(sc["time"])
        due = now.replace(hour=h, minute=m, second=0, microsecond=0)
        if sc["freq"] == "hebdomadaire":
            due -= timedelta(days=(now.weekday() - sc["day"]) % 7)
        if due > now:
            due -= timedelta(days=7 if sc["freq"] == "hebdomadaire" else 1)
        # PC éteint à l'heure prévue : rattrapée dans les 12 heures (3 jours si elle est hebdomadaire). Jeu ou film : plus tard
        if last < due and now - due < timedelta(hours=12 if sc["freq"] == "quotidienne" else 72) and not winsys.user_busy():
            self.settings["schedule"] = {**sc, "last": now.isoformat(timespec="minutes")}
            self.log("Analyse planifiée démarrée")
            self.notify("Analyse planifiée", f"Analyse {sc['type']} en cours…", page="scan")
            self.start_scan(sc["type"], show=False)         # en arrière-plan : la fenêtre ne passe pas devant

    # ------------------------------------------------------------------ événements temps réel
    def _on_event(self, kind, d):
        if not hasattr(self, "pages"):   # événement reçu pendant la construction de la fenêtre
            if kind == "log":
                self.log(d)
            else:
                QTimer.singleShot(500, lambda: self._on_event(kind, d))
            return
        prot, dash = self.pages["protection"], self.pages["dashboard"]
        if kind == "log":
            self.log(d)
        elif kind == "threat":
            name = Path(d["path"]).name
            history.add("Temps réel", d, d.get("action", ""))
            what, page = self._outcome(d)
            self._alert(what, f"{d.get('threat')}\n{name} : {d.get('action')}", page=page)
            prot.add_live("Menace", d["path"], d.get("action", ""), C["bad"])
            dash.add_activity(f"{what} : {d.get('threat')} ({name})", "bad")
            self.log(f"[TEMPS RÉEL] {d.get('threat')} – {d['path']} – {d.get('action')}")
            self._tick()
        elif kind == "suspect":
            history.add("Temps réel", d, "signalé")
            self._alert("Fichier suspect", f"{Path(d['path']).name}\n{(d['reasons'] or [''])[0]}", critical=False)
            prot.add_live("Suspect", d["path"], "signalé", C["warn"])
            dash.add_activity(f"Fichier suspect : {Path(d['path']).name}", "warn")
        elif kind == "usb":
            new = d["event"] == "connecté"
            self.notify(d["what"], f"{d['drive']} : {d['event']}" + (" · analyse automatique" if new and self.settings["usb_autoscan"] else ""),
                        page="devices")
            if new:
                QTimer.singleShot(1500, lambda: self._offer_pack(d["drive"]))
            prot.add_live("Disque", f"{d['what']} {d['drive']}", d["event"])
            dash.add_activity(f"{d['what']} {d['drive']} : {d['event']}")
            if self.stack.currentWidget() is self.pages["devices"]:
                self.pages["devices"].on_show()
        elif kind == "android_device":
            txt = f"{d.get('model', d['serial'])} {d['event']}" + (f" · {d['apps']} applications analysées" if d.get("apps") else "")
            self.notify("Téléphone Android", txt, page="devices")
            prot.add_live("Android", d.get("model", d["serial"]), d["event"])
            dash.add_activity(f"Android : {txt}")
        elif kind == "android_app":
            history.add(f"Android ({d.get('model', '')})", d, "signalé")
            self.notify(f"Application {d['verdict'].lower()} sur {d.get('model', 'le téléphone')}",
                        f"{d['package']}\n{(d['reasons'] or [''])[0]}", d["verdict"] == MALWARE, page="devices")
            prot.add_live("Android", d["package"], d["verdict"].lower(), C["bad"] if d["verdict"] == MALWARE else C["warn"])
            dash.add_activity(f"Application à risque : {d['package']}", "bad" if d["verdict"] == MALWARE else "warn")
        elif kind == "startup":
            it = d.get("startup_item", {})
            bad = d["verdict"] in (MALWARE, SUSPECT)
            if bad:
                history.add("Protection du démarrage", d, d.get("action", ""))
            page = self._outcome(d)[1] if d["verdict"] == MALWARE else "performance"
            self.notify("Nouveau programme au démarrage" if not bad else "Démarrage : programme dangereux" if d["verdict"] == MALWARE
                        else "Démarrage : programme à vérifier",
                        f"{it.get('name')} ({it.get('source')})\n{d.get('action')}", d["verdict"] == MALWARE, page=page)
            prot.add_live("Démarrage", f"{it.get('name')} → {d['path']}", d.get("action", ""), C["bad"] if bad else None)
            dash.add_activity(f"Démarrage : {it.get('name')} ({d['verdict'].lower()})", "bad" if bad else "info")
        elif kind == "exec_blocked":
            name = Path(d.get("path") or "?").name
            history.add("Protection à l'exécution", d, d.get("action", ""))
            self._alert("Exécution bloquée", f"{d.get('threat')}\n{name} : {d.get('action')}", page=self._outcome(d)[1])
            prot.add_live("Exécution", f"{name}  {d.get('cmdline', '')[:120]}", d.get("action", ""), C["bad"])
            dash.add_activity(f"Exécution bloquée : {name} ({d.get('threat')})", "bad")
            self.log(f"[EXÉCUTION BLOQUÉE] {d.get('threat')} – {d.get('path')} – {d.get('cmdline', '')[:300]}")
            self._tick()
        elif kind == "exec_suspect":
            name = Path(d.get("path") or "?").name
            history.add("Protection à l'exécution", d, "autorisé (suspect)")
            prot.add_live("Exécution", name, "suspect, autorisé", C["warn"])
        elif kind == "ransomware":
            self._ransomware(d)
        elif kind == "device_access":
            self.notify(f"Accès au {d['device']}", f"{d['name']} utilise votre {d['device']}.\n"
                        "Si ce n'est pas vous, cliquez ici.", True, page="privacy")
            history.add("Webcam et micro", {"path": d["app"], "verdict": "SUSPECT", "threat": f"Accès au {d['device']}"}, "signalé")
            dash.add_activity(f"{d['name']} utilise le {d['device']}", "warn")
            prot.add_live("Confidentialité", d["app"], f"accès au {d['device']}", C["warn"])
        elif kind == "network":
            self.log(f"Réseau : {'EN LIGNE' if d['online'] else 'hors ligne'} – {d['reason']}")
            if d.get("went_online"):
                QTimer.singleShot(3000, self._maybe_auto_update)
            self.refresh_all()
            if self.stack.currentWidget() is self.pages["settings"]:
                self.pages["settings"].on_show()
        elif kind == "clamav":
            self._clam_sigs = self._count_clam_sigs()
            if d["ok"]:
                self.engine.forget()            # les verdicts rendus avant ClamAV sont réévalués
                self._clam_warned = False
            elif self.settings["clamav"] and self.clamav.state in ("erreur", "indisponible") \
                    and not getattr(self, "_clam_warned", False):
                self._clam_warned = True
                self.notify("ClamAV n'a pas démarré", f"{(self.clamav.last_error or '')[:150]}\nMalryx reste actif avec ses "
                            "autres moteurs. Réglages → « Tester ClamAV ».", True, page="settings")
            self.refresh_all()
            if self.stack.currentWidget() is self.pages["settings"]:
                self.pages["settings"].on_show()
        elif kind == "sleep_auto":
            dash.add_activity(f"Mode veille : {d['name']} endormi ({d['mem'] / 1e6:.0f} Mo libérés pour le processeur)")
        elif kind == "sleep_wake":
            dash.add_activity(f"Mode veille : {d} réveillé")
        elif kind == "state":
            self.refresh_all()

    def _outcome(self, d):
        """Menace trouvée par une protection : comptée si elle est écartée, sinon ajoutée aux menaces à traiter.
        Renvoie (titre, page à ouvrir)."""
        if d.get("treated"):
            self.close_threats([d], treated=True)
            return "Menace bloquée", "history"
        if not d.get("behavior"):           # comportement : le fichier lui-même (PowerShell…) n'est pas une menace
            self.threats.add([{**d, "verdict": MALWARE}])
        return "Menace détectée", "threats"

    def _offer_pack(self, drive):
        """Clé USB branchée contenant un pack de signatures plus récent : proposer l'installation."""
        from .. import packs

        def look():                         # vérifier un pack, c'est relire 300 Mo sur la clé : jamais dans la fenêtre
            found = packs.find_on(drive)[:1]
            return packs.inspect(found[0]) if found else None

        def seen(inf):
            if isinstance(inf, packs.PackError):
                self.notify("Pack de signatures refusé", f"{drive} : {inf}", True, page="settings")
            elif isinstance(inf, Exception):
                self.log(f"Pack de signatures illisible sur {drive} : {inf}")
            elif inf and inf["newer"]:
                self.go("settings"); self.show_window()
                self.pages["settings"].offer_pack(inf)
        self._pack_w = FuncWorker(look)
        self._pack_w.result.connect(seen)
        self._pack_w.start()

    def _ransomware(self, d):
        self.log(f"[RANSOMWARE] {d['reason']} – suspendu : {d.get('suspended')}")
        self.notify("Ransomware bloqué" if d.get("suspended") else "Fichiers en danger", d["reason"], True)
        self.pages["dashboard"].add_activity("Activité de ransomware bloquée", "bad")
        self.pages["protection"].add_live("Ransomware", d["reason"], "processus suspendu" if d.get("suspended") else "alerte", C["bad"])
        self.show_window()
        dlg = RansomwareDialog(self, d)
        dlg.exec()
        sus = (d.get("suspended") or [None])[0]
        if dlg.choice == "kill" and sus:
            exe = self.ransomware.terminate(sus["pid"])
            res = {"path": exe, "verdict": MALWARE, "threat": "Ransomware (comportement)", "reasons": [d["reason"]], "sha256": None}
            from .. import treat

            def treated(r):
                _, action, why = (None, None, str(r)) if isinstance(r, Exception) else r[0]
                history.add("Anti-ransomware", res, "arrêté + quarantaine" if action else f"arrêté (quarantaine impossible : {why})")
                self.close_threats([res], treated=True)         # arrêté : il ne chiffre plus rien
                self.start_scan("rapide")
            if exe and Path(exe).exists():
                self._ransom_w = TaskWorker(treat.neutralize, [res])
                self._ransom_w.result.connect(treated); self._ransom_w.start()
            else:
                self.start_scan("rapide")
        elif dlg.choice == "resume" and sus:
            self.settings.allow([sus["exe"]] if sus.get("exe") else [])
            self.ransomware.resume(sus["pid"])
            history.add("Anti-ransomware", {"path": sus.get("exe"), "verdict": "SUSPECT", "threat": "Ransomware (comportement)"},
                        "autorisé par l'utilisateur")
        elif dlg.choice == "scan":
            self.start_scan("rapide")

    # ------------------------------------------------------------------ fermeture
    def closeEvent(self, e):
        # sans zone de notification, une fenêtre cachée ne pourrait plus être rouverte
        if self._quitting or not self.settings["minimize_to_tray"] or not QSystemTrayIcon.isSystemTrayAvailable():
            self.cleanup()
            e.accept()
            QApplication.quit()
            return
        e.ignore()
        self.hide()
        if not self._tray_hint:
            self.notify("Malryx continue de vous protéger", "Malryx reste actif dans la zone de notification.")
            self._tray_hint = True

    def cleanup(self):
        if self._cleaned:           # appelé à la fermeture, puis par Qt
            return
        self._cleaned = True
        self.server.close()         # un fichier choisi maintenant dans l'Explorateur attend le prochain Malryx, au lieu d'être perdu
        self.hide(); self.tray.hide()       # la fermeture paraît immédiate ; l'arrêt de ClamAV prend quelques secondes
        for t in (self.timer, self.sched, self._ask_timer):
            t.stop()
        for comp in (self.execguard, self.sleep_mgr, self.devmon, self.netmon):
            try:
                comp.stop()   # le mode veille réveille toutes les applications endormies
            except Exception:
                pass
        for step in (stop_all, self.rtp.stop, self.engine.save_known, self.clamav.shutdown,
                     *((self.adb.kill_server,) if self.adb else ())):
            try:
                step()
            except Exception:
                pass

    def quit(self):
        self._quitting = True
        self.close()


_LOCK = None


def _send(msg):
    """Vrai si un Malryx est ouvert et a bien reçu la demande (sur un PC très chargé, elle pouvait se perdre)."""
    s = QLocalSocket()
    s.connectToServer(SERVER)
    if not s.waitForConnected(400):
        return False
    s.write(msg.encode("utf-8"))
    while s.bytesToWrite() and s.waitForBytesWritten(3000):
        pass
    sent = not s.bytesToWrite()
    s.disconnectFromServer()
    if s.state() != QLocalSocket.LocalSocketState.UnconnectedState:
        s.waitForDisconnected(1000)
    return sent


def send_to_running(args, wait=30):
    """Si Malryx est déjà ouvert, lui transmet la demande et renvoie True.

    Dix fichiers choisis dans l'Explorateur → « Analyser avec Malryx » lancent dix Malryx en même temps : un seul s'ouvre, les
    autres attendent qu'il soit prêt et lui passent leur fichier (avant, dix s'ouvraient, chacun avec son ClamAV de 1,2 Go)."""
    global _LOCK
    msg = "scan\t" + "\t".join(args.scan) if args.scan else "already" if args.minimized else "show"
    _LOCK = QLockFile(str(data_dir("instance.lock")))
    _LOCK.setStaleLockTime(0)           # jamais périmé tant que ce Malryx tourne
    end = time.monotonic() + wait
    while time.monotonic() < end:
        if _send(msg):
            return True
        if _LOCK.tryLock(0) or _LOCK.error() != QLockFile.LockFailedError:
            return False
        time.sleep(0.2)
    return False                        # l'autre ne répond plus : s'ouvrir quand même

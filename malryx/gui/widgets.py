"""Composants visuels : bouclier animé, interrupteur, cartes, tableaux."""
import math
import time

from PySide6.QtCore import (Property, QEasingCurve, QEvent, QItemSelectionModel, QPointF, QPropertyAnimation, QRectF, QSize, Qt,
                            QTimer, Signal)
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QRadialGradient
from PySide6.QtWidgets import (QAbstractItemView, QFrame, QHBoxLayout, QHeaderView, QLabel, QPushButton, QSizePolicy, QStyledItemDelegate,
                               QTableWidget, QTableWidgetItem, QTreeWidget, QVBoxLayout, QWidget)

from .theme import C, VERDICT_COLORS, pixmap


class Card(QFrame):
    def __init__(self, parent=None, pad=18, spacing=10):
        super().__init__(parent)
        self.setObjectName("Card")
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(pad, pad, pad, pad)
        self.lay.setSpacing(spacing)


def label(text="", obj=None, muted=False, wrap=False):
    l = QLabel(text)
    if obj:
        l.setObjectName(obj)
    if muted:
        l.setProperty("muted", True)
    if wrap:
        l.setWordWrap(True)
    return l


def icon_label(name, color=C["text"], size=20):
    l = QLabel()
    l.setPixmap(pixmap(name, color, size))
    l.setFixedSize(size + 4, size + 4)
    return l


class Toggle(QWidget):
    """Interrupteur animé façon Windows 11."""
    toggled = Signal(bool)

    def __init__(self, checked=False, parent=None):
        super().__init__(parent)
        self.setFixedSize(46, 26)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self._checked = checked
        self._pos, self._ring = 1.0 if checked else 0.0, False
        # surtout pas « pos » : c'est déjà la position du widget dans Qt, l'animation déplacerait l'interrupteur
        self.anim = QPropertyAnimation(self, b"knob", self)
        self.anim.setDuration(160)
        self.anim.setEasingCurve(QEasingCurve.OutCubic)

    def isChecked(self):
        return self._checked

    def setChecked(self, v, emit=False):
        v = bool(v)
        if v == self._checked:
            return
        self._checked = v
        self.anim.stop()
        self.anim.setStartValue(self._pos)
        self.anim.setEndValue(1.0 if v else 0.0)
        self.anim.start()
        if emit:
            self.toggled.emit(v)

    def mouseReleaseEvent(self, e):
        if e.button() == Qt.LeftButton and self.rect().contains(e.position().toPoint()):        # relâché à côté : annulé
            self.setChecked(not self._checked, emit=True)

    def keyPressEvent(self, e):
        if e.key() in (Qt.Key_Space, Qt.Key_Return, Qt.Key_Enter) and not e.isAutoRepeat():
            self.setChecked(not self._checked, emit=True)
        else:
            super().keyPressEvent(e)

    def focusInEvent(self, e):
        self._ring = e.reason() in (Qt.TabFocusReason, Qt.BacktabFocusReason)       # contour seulement au clavier
        super().focusInEvent(e)

    def focusOutEvent(self, e):
        self._ring = False
        super().focusOutEvent(e)

    def _get(self):
        return self._pos

    def _set(self, v):
        self._pos = v
        self.update()

    knob = Property(float, _get, _set)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        on = QColor(C["accent"]); off = QColor(C["border"])
        bg = QColor(int(off.red() + (on.red() - off.red()) * self._pos),
                    int(off.green() + (on.green() - off.green()) * self._pos),
                    int(off.blue() + (on.blue() - off.blue()) * self._pos))
        if not self.isEnabled():
            bg.setAlpha(90)
        p.setPen(Qt.NoPen); p.setBrush(bg)
        p.drawRoundedRect(QRectF(0, 0, 46, 26), 13, 13)
        p.setBrush(QColor("white"))
        p.drawEllipse(QRectF(3 + self._pos * 20, 3, 20, 20))
        if self._ring:
            p.setPen(QPen(QColor("white"), 2)); p.setBrush(Qt.NoBrush)
            p.drawRoundedRect(QRectF(1, 1, 44, 24), 12, 12)


class SettingRow(QWidget):
    """Ligne : titre + description à gauche, contrôle à droite."""
    def __init__(self, title, desc, control, parent=None):
        super().__init__(parent)
        h = QHBoxLayout(self)
        h.setContentsMargins(0, 6, 0, 6)
        v = QVBoxLayout(); v.setSpacing(2)
        t = QLabel(title); t.setStyleSheet("font-weight:600")
        v.addWidget(t)
        if desc:
            v.addWidget(label(desc, muted=True, wrap=True))
        h.addLayout(v, 1)
        h.addWidget(control, 0, Qt.AlignVCenter)
        self.control = control
        for t in [control] if isinstance(control, Toggle) else control.findChildren(Toggle):
            t.setAccessibleName(title)          # lu par le Narrateur de Windows


class Shield(QWidget):
    """Grand bouclier lumineux dont la couleur reflète l'état de protection."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumSize(170, 170)
        self.state = "ok"
        self.beat = QTimer(self, interval=50)       # 20 images par seconde suffisent à une lueur lente, au lieu de 60
        self.beat.timeout.connect(self.update)

    def setState(self, s):
        if s != self.state:
            self.state = s
            self.update()

    def showEvent(self, e):
        self.beat.start()
        super().showEvent(e)

    def hideEvent(self, e):
        self.beat.stop()            # autre page ou fenêtre réduite : plus aucun calcul
        super().hideEvent(e)

    def paintEvent(self, _):
        pulse = (1 - math.cos(time.monotonic() * 2 * math.pi / 2.6)) / 2
        col = QColor({"ok": C["ok"], "warn": C["warn"], "bad": C["bad"], "off": C["muted"]}[self.state])
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        s = min(w, h)
        cx, cy = w / 2, h / 2
        glow = QRadialGradient(QPointF(cx, cy), s / 2)
        g = QColor(col); g.setAlpha(int(55 + 45 * pulse))
        glow.setColorAt(0, g); g2 = QColor(col); g2.setAlpha(0); glow.setColorAt(1, g2)
        p.setPen(Qt.NoPen); p.setBrush(QBrush(glow))
        p.drawEllipse(QPointF(cx, cy), s / 2, s / 2)

        k = s * 0.30
        path = QPainterPath()
        path.moveTo(cx, cy - k * 1.15)
        path.lineTo(cx + k, cy - k * 0.72)
        path.lineTo(cx + k, cy - k * 0.05)
        path.cubicTo(cx + k, cy + k * 0.7, cx + k * 0.45, cy + k * 1.05, cx, cy + k * 1.25)
        path.cubicTo(cx - k * 0.45, cy + k * 1.05, cx - k, cy + k * 0.7, cx - k, cy - k * 0.05)
        path.lineTo(cx - k, cy - k * 0.72)
        path.closeSubpath()
        fill = QColor(col); fill.setAlpha(235)
        p.setBrush(fill)
        p.setPen(QPen(QColor(255, 255, 255, 60), 2))
        p.drawPath(path)

        pen = QPen(QColor("white"), s * 0.045, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        p.setPen(pen); p.setBrush(Qt.NoBrush)
        if self.state == "ok":
            m = QPainterPath(); m.moveTo(cx - k * 0.42, cy + k * 0.05)
            m.lineTo(cx - k * 0.1, cy + k * 0.38); m.lineTo(cx + k * 0.45, cy - k * 0.25)
            p.drawPath(m)
        elif self.state == "off":
            p.drawLine(QPointF(cx - k * 0.35, cy - k * 0.25), QPointF(cx + k * 0.35, cy + k * 0.45))
            p.drawLine(QPointF(cx + k * 0.35, cy - k * 0.25), QPointF(cx - k * 0.35, cy + k * 0.45))
        else:
            p.drawLine(QPointF(cx, cy - k * 0.4), QPointF(cx, cy + k * 0.2))
            p.drawPoint(QPointF(cx, cy + k * 0.55))


class StatCard(Card):
    def __init__(self, icon, title, value="0", color=C["accent"]):
        super().__init__(pad=16, spacing=4)
        top = QHBoxLayout()
        top.addWidget(icon_label(icon, color, 18))
        top.addWidget(label(title, muted=True))
        top.addStretch()
        self.lay.addLayout(top)
        self.value = label(value, "StatValue")
        self.lay.addWidget(self.value)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set(self, v):
        self.value.setText(str(v))


class StatusDot(QWidget):
    def __init__(self, color=C["muted"], parent=None):
        super().__init__(parent)
        self.color = color
        self.setFixedSize(12, 12)

    def setColor(self, c):
        self.color = c
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        g = QColor(self.color); g.setAlpha(60)
        p.setBrush(g); p.drawEllipse(0, 0, 12, 12)
        p.setBrush(QColor(self.color)); p.drawEllipse(3, 3, 6, 6)


class EngineRow(QWidget):
    def __init__(self, icon, name):
        super().__init__()
        h = QHBoxLayout(self)
        h.setContentsMargins(0, 4, 0, 4)
        h.addWidget(icon_label(icon, C["muted"], 18))
        n = QLabel(name); n.setStyleSheet("font-weight:600")
        h.addWidget(n)
        h.addStretch()
        self.status = label("", muted=True)
        h.addWidget(self.status)
        self.dot = StatusDot()
        h.addWidget(self.dot)

    def set(self, text, color, tip=""):
        self.status.setText(text)
        self.dot.setColor(color)
        self.setToolTip(tip)


class _PathDelegate(QStyledItemDelegate):
    """Chemin trop long : coupé au MILIEU, le nom du fichier reste lisible."""
    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        option.textElideMode = Qt.ElideMiddle


class Hint(QLabel):
    """Message au milieu d'un tableau ou d'une liste vide : que faire, ou pourquoi il n'y a rien. Disparaît à la première ligne."""
    def __init__(self, view, text=""):
        super().__init__(text, view.viewport())
        self.setProperty("muted", True)
        self.setAlignment(Qt.AlignCenter); self.setWordWrap(True); self.setMargin(20)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self._m = m = view.model()
        for sig in (m.rowsInserted, m.rowsRemoved, m.modelReset):
            sig.connect(self._check)
        view.viewport().installEventFilter(self)
        self._check()

    def eventFilter(self, _view, e):
        if e.type() == QEvent.Resize:
            self.resize(e.size())
        return False

    def _check(self, *_):
        self.setVisible(not self._m.rowCount())


class Table(QTableWidget):
    """Colonnes à la largeur de leur contenu, sans jamais écraser la colonne extensible : un texte très long
    dans une autre colonne est coupé par « … » (texte complet dans l'infobulle et la fiche de détail)."""
    STRETCH_MIN = 0.30          # part de la largeur toujours réservée à la colonne extensible

    def __init__(self, headers, stretch_col=None, parent=None, path_col=None, hint=""):
        super().__init__(0, len(headers), parent)
        self.hint = Hint(self, hint)
        self.setHorizontalHeaderLabels(headers)
        self.verticalHeader().hide()
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.verticalHeader().setDefaultSectionSize(36)
        hh = self.horizontalHeader()
        hh.setHighlightSections(False)
        hh.setSectionResizeMode(QHeaderView.Fixed)
        if stretch_col is not None:
            hh.setSectionResizeMode(stretch_col, QHeaderView.Stretch)
        hh.setStretchLastSection(stretch_col is None)
        self.setSortingEnabled(False)
        self.stretch_col = len(headers) - 1 if stretch_col is None else stretch_col
        if path_col is not None:
            self.setItemDelegateForColumn(path_col, _PathDelegate(self))
        self._fit_timer = QTimer(self); self._fit_timer.setSingleShot(True); self._fit_timer.setInterval(0)
        self._fit_timer.timeout.connect(self.fit_columns)
        for sig in (self.model().rowsInserted, self.model().rowsRemoved, self.model().dataChanged):
            sig.connect(lambda *_: self._fit_timer.start())

    def sizeHint(self):
        return super().sizeHint().boundedTo(QSize(256, 130))        # le tableau prend la place qui reste, il n'en réclame pas

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.fit_columns()

    def fit_columns(self):
        hh = self.horizontalHeader()
        want = {c: max(self.sizeHintForColumn(c), hh.sectionSizeHint(c))
                for c in range(self.columnCount()) if c != self.stretch_col}
        for c in want:                      # boutons placés dans les cellules : jamais rognés
            for r in range(self.rowCount()):
                b = self.cellWidget(r, c)
                if b:
                    b.ensurePolished(); want[c] = max(want[c], b.sizeHint().width() + 16)     # + marges de la cellule
        left = int(self.viewport().width() * (1 - self.STRETCH_MIN))
        # les colonnes étroites gardent leur largeur ; les plus larges se partagent équitablement le reste
        for i, c in enumerate(sorted(want, key=want.get)):
            w = min(want[c], max(40, left // (len(want) - i)))
            self.setColumnWidth(c, w)
            left -= w

    def add_row(self, values, data=None, verdict_col=None):
        r = self.rowCount()
        self.insertRow(r)
        for c, v in enumerate(values):
            it = QTableWidgetItem(str(v) if v is not None else "")
            it.setToolTip(str(v) if v is not None else "")
            if c == verdict_col:
                col = VERDICT_COLORS.get(str(v), C["text"])
                it.setForeground(QColor(col))
                f = QFont(); f.setBold(True); it.setFont(f)
            if c == 0 and data is not None:
                it.setData(Qt.UserRole, data)
            self.setItem(r, c, it)
        return r

    def refill(self, rows, key):
        """Remplace le contenu sans perdre la sélection ni la position. rows : [(valeurs, donnée)] ; key(donnée) : ce qui identifie
        une ligne d'une actualisation à l'autre."""
        picked, pos = {key(d) for _, d in self.selected_data()}, self.verticalScrollBar().value()
        self.setUpdatesEnabled(False)
        self.setRowCount(0)
        for values, d in rows:
            r = self.add_row(values, data=d)
            if key(d) in picked:
                self.selectionModel().select(self.model().index(r, 0), QItemSelectionModel.Select | QItemSelectionModel.Rows)
        self.verticalScrollBar().setValue(pos)
        self.setUpdatesEnabled(True)

    def set_verdict(self, r, col, res):
        """Verdict d'une analyse dans une cellule, avec ses raisons dans l'infobulle."""
        it = QTableWidgetItem(res["verdict"])
        it.setForeground(QColor(VERDICT_COLORS.get(res["verdict"], C["muted"])))
        it.setToolTip("\n".join(res.get("reasons", [])))
        self.setItem(r, col, it)

    def selected_data(self):
        rows = sorted({i.row() for i in self.selectedItems()})
        return [(r, self.item(r, 0).data(Qt.UserRole)) for r in rows if self.item(r, 0)]

    def all_data(self):
        return [(r, self.item(r, 0).data(Qt.UserRole)) for r in range(self.rowCount()) if self.item(r, 0)]


class SelectAll(QPushButton):
    """« Tout sélectionner » / « Tout désélectionner » pour un tableau ou un arbre de résultats.
    Agit sur les cases à cocher s'il y en a, sinon sur la sélection des lignes. Le texte suit l'état réel."""
    def __init__(self, view, keep=None):
        super().__init__("Tout sélectionner")
        self.view, self.keep = view, keep or (lambda it: False)     # keep : éléments jamais cochés d'office
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumWidth(self.fontMetrics().horizontalAdvance("Tout désélectionner") + 40)
        self._t = QTimer(self); self._t.setSingleShot(True); self._t.setInterval(0)
        self._t.timeout.connect(self.refresh)
        m = view.model()
        for sig in (m.rowsInserted, m.rowsRemoved, m.dataChanged, m.modelReset, view.itemSelectionChanged):
            sig.connect(self._later)        # méthode et non lambda : Qt la déconnecte tout seul à la fermeture
        self.clicked.connect(self._toggle)
        self.refresh()

    def _later(self, *_):
        self._t.start()

    def _boxes(self):
        v = self.view
        if isinstance(v, QTreeWidget):
            its = [v.topLevelItem(i).child(j) for i in range(v.topLevelItemCount()) for j in range(v.topLevelItem(i).childCount())]
            return [i for i in its if not self.keep(i)]
        its = [v.item(r, 0) for r in range(v.rowCount())]
        return [i for i in its if i and i.data(Qt.CheckStateRole) is not None and i.flags() & Qt.ItemIsUserCheckable]

    @staticmethod
    def _on(it):
        return Qt.CheckState(it.checkState(0) if hasattr(it, "childCount") else it.checkState()) == Qt.Checked

    def _all(self):
        if self.by_box:
            return all(map(self._on, self.boxes))
        return len(self.view.selectionModel().selectedRows()) == self.view.rowCount()

    def refresh(self):
        v = self.view
        self.boxes = self._boxes()
        self.by_box = isinstance(v, QTreeWidget) or v.horizontalHeaderItem(0).text() == ""
        n = len(self.boxes) if self.by_box else sum(bool(d) for _, d in v.all_data())
        self.setEnabled(n > 0)
        self.setText("Tout désélectionner" if n and self._all() else "Tout sélectionner")

    def _toggle(self):
        self.refresh()
        on = not self._all()
        if self.by_box:
            for it in self.boxes:
                it.setCheckState(*((0,) if hasattr(it, "childCount") else ()), Qt.Checked if on else Qt.Unchecked)
        elif on:
            self.view.selectAll(); self.view.setFocus()
        else:
            self.view.clearSelection()
        self.refresh()


class EmptyState(QWidget):
    def __init__(self, icon, title, text):
        super().__init__()
        # centré par des espaces, et non par setAlignment : Qt calculerait la hauteur du texte pour une autre largeur que la vraie,
        # et la dernière ligne manquerait
        v = QVBoxLayout(self)
        v.addStretch()
        il = icon_label(icon, C["muted"], 44)
        v.addWidget(il, 0, Qt.AlignHCenter)
        t = label(title, "Section"); t.setAlignment(Qt.AlignCenter)
        v.addWidget(t)
        d = label(text, muted=True, wrap=True); d.setAlignment(Qt.AlignCenter); d.setMaximumWidth(460)
        row = QHBoxLayout()
        row.addStretch(1); row.addWidget(d, 1000); row.addStretch(1)
        v.addLayout(row)
        v.addStretch()

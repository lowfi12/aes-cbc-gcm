import os

import webview
from qtpy.QtCore import QEvent, QObject, Qt
from qtpy.QtWidgets import QApplication
from webview.platforms import qt

from app import app

TITLE_BAR_HEIGHT = 22
BUTTONS_WIDTH = 60


class TitleBarDrag(QObject):
    def __init__(self, view):
        super().__init__(view)
        self.view = view

    def eventFilter(self, target, event):
        if (
            event.type() != QEvent.Type.MouseButtonPress
            or target.parent() is not self.view
        ):
            return False
        if event.button() != Qt.MouseButton.LeftButton:
            return False

        window = self.view.window()
        pos = event.position()
        on_title = (
            pos.y() < TITLE_BAR_HEIGHT and pos.x() < window.width() - BUTTONS_WIDTH
        )
        if on_title:
            window.windowHandle().startSystemMove()
        return False


original_init = qt.BrowserView.WebView.__init__


def init_with_drag(self, parent=None):
    original_init(self, parent)
    self.title_drag = TitleBarDrag(self)
    QApplication.instance().installEventFilter(self.title_drag)


qt.BrowserView.WebView.__init__ = init_with_drag


class Controls:
    def __init__(self):
        self._maximized = False

    def minimize(self):
        webview.windows[0].minimize()

    def maximize(self):
        window = webview.windows[0]
        if self._maximized:
            window.restore()
        else:
            window.maximize()
        self._maximized = not self._maximized

    def close(self):
        webview.windows[0].destroy()


if __name__ == "__main__":
    webview.create_window(
        "Kripto.exe",
        app,
        js_api=Controls(),
        width=880,
        height=620,
        min_size=(760, 480),
        frameless=True,
        easy_drag=False,
        background_color="#C0C0C0",
    )
    webview.start(gui="qt")
    os._exit(0)

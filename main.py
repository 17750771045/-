"""Itensoft SGD 解密工具 —— 应用程序入口 (GUI)。

MVVM 架构:
    ui/     视图层 (View)
    model/  视图模型 (ViewModel)
    tools/  底层解密模型 (rc4 / sgd)
"""

import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from model.decrypt_viewmodel import DecryptViewModel
from ui.main_window import MainWindow


def _resource_path(name: str) -> Path:
    """兼容 PyInstaller 打包后的资源路径 (sys._MEIPASS)。"""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
    return base / "resources" / name


def _load_style(app: QApplication) -> None:
    qss = _resource_path("style.qss")
    if qss.exists():
        app.setStyleSheet(qss.read_text(encoding="utf-8"))


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("Itensoft SGD 解密")
    _load_style(app)

    viewmodel = DecryptViewModel()
    window = MainWindow(viewmodel)
    window.show()

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

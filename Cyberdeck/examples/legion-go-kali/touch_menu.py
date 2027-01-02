#!/usr/bin/env python3
"""Large-button touch menu. Edit menu.json to change it; anyone who can edit that file chooses what the buttons run."""
import json
import shlex
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(path):
    menu = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(menu, dict) or not menu:
        raise ValueError("menu.json needs at least one page")
    for page, buttons in menu.items():
        for b in buttons:
            if set(b) != {"label", "run", "terminal"} or not isinstance(b["terminal"], bool) or not b["run"].strip():
                raise ValueError(f"Check the buttons on the page {page!r}")
    return menu


def command(button):
    """Terminal buttons go through bash, so they can use && and pipes. Others start the program directly."""
    if button["terminal"]:
        return ["konsole", "--separate", "-e", "bash", "-c", button["run"] + '\necho; read -rp "Press Enter to close "']
    return shlex.split(button["run"])


def main():
    from PyQt6.QtWidgets import QApplication, QGridLayout, QMessageBox, QPushButton, QTabWidget, QWidget
    menu = load(sys.argv[1] if len(sys.argv) > 1 else HERE / "menu.json")
    app = QApplication(sys.argv[:1])
    tabs = QTabWidget()
    tabs.setWindowTitle("Touch Menu")
    tabs.resize(1000, 620)
    tabs.setStyleSheet("QPushButton{font-size:17px;padding:14px}QTabBar::tab{font-size:18px;padding:12px 24px}")

    def start(button):
        try:
            subprocess.Popen(command(button), cwd=HERE, start_new_session=True)
        except FileNotFoundError as error:
            QMessageBox.warning(tabs, "Not installed", f"{error.filename} isn't installed")

    for page, buttons in menu.items():
        sheet = QWidget()
        grid = QGridLayout(sheet)
        for i, b in enumerate(buttons):
            key = QPushButton(b["label"])
            key.setMinimumHeight(80)
            key.clicked.connect(lambda _checked, b=b: start(b))
            grid.addWidget(key, i // 3, i % 3)
        grid.setRowStretch(len(buttons) // 3 + 1, 1)
        tabs.addTab(sheet, page)
    tabs.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

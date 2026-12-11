#!/usr/bin/env python3
"""Local control panel for the CPU and peripheral emulator."""

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import tkinter as tk
from tkinter import ttk

ROOT = Path(__file__).resolve().parent
LCD_WIDTH, LCD_HEIGHT = 256, 192
BACKGROUND = "#17191b"
KEYS = {
    "V/M": "VM", "A/B": "AB", "GM": "GM", "X": "X", "BAND": "BAND",
    "DISP": "DISP", "BACK": "BACK", "MONI": "MONI", "SQL": "SQL", "PTT": "PTT",
}


def rounded(canvas, x, y, right, bottom, radius, **style):
    return canvas.create_polygon(
        x, y + radius, x, y, x + radius, y, right - radius, y, right, y, right, y + radius,
        right, bottom - radius, right, bottom, right - radius, bottom, x + radius, bottom,
        x, bottom, x, bottom - radius, smooth=True, **style,
    )


def draw_radio(face):
    # Case proportions and the front key rows follow the FT3DR body.
    rounded(face, 108, 147, 430, 632, 35, fill="#0c0e0f", outline="")
    rounded(face, 125, 131, 420, 621, 30, fill="#1b1e21", outline="#4a4d50", width=2)
    rounded(face, 131, 138, 414, 616, 27, fill="#25292c", outline="#363a3e")
    rounded(face, 143, 20, 175, 151, 9, fill="#202327", outline="#4e5256")
    for x, tone in enumerate(("#4b4f53", "#383c40", "#303438", "#282c30", "#222629", "#1a1c1e")):
        face.create_line(147 + x * 4, 31, 147 + x * 4, 130, fill=tone, width=4)
    rounded(face, 136, 121, 182, 155, 8, fill="#2d3134", outline="#64686b")
    rounded(face, 133, 137, 186, 159, 7, fill="#1d2023", outline="#494d50")
    rounded(face, 370, 76, 406, 128, 8, fill="#303439", outline="#686d70")
    rounded(face, 359, 115, 417, 158, 10, fill="#202426", outline="#55595c")
    for x in range(376, 402, 5):
        face.create_line(x, 84, x, 115, fill="#111416", width=2)
    for x in range(366, 413, 5):
        face.create_line(x, 122, x, 146, fill="#474b4e")
    rounded(face, 226, 121, 319, 156, 11, fill="#383d41", outline="#54595e")
    face.create_text(272, 143, text="GPS", fill="#171a1c", font=("Helvetica", 14, "bold"))
    rounded(face, 145, 166, 176, 175, 4, fill="#252c28", outline="#4f5852")
    rounded(face, 134, 181, 404, 433, 18, fill="#131618", outline="#53575b", width=2)
    rounded(face, 139, 189, 399, 394, 9, fill="#080b0c", outline="#343a3e")
    face.create_text(269, 407, text="YAESU", fill="#d3d6d7", font=("Helvetica", 16, "bold italic"))
    face.create_text(269, 423, text="FT3D", fill="#a9afb4", font=("Helvetica", 9, "bold"))
    for y in range(530, 603, 16):
        face.create_polygon(141, y, 402, y, 388, y+9, 153, y+9, fill="#363b3f", outline="#24282b")
        rounded(face, 162, y+2, 381, y+10, 5, fill="#090b0d", outline="")
    face.create_line(146, 611, 397, 611, fill="#474b4d")


class RadioKey(tk.Canvas):
    def __init__(self, face, label, width, height, color, press, release=None):
        super().__init__(face, width=width, height=height, bg=color, takefocus=True,
                         highlightthickness=0, cursor="hand2")
        self.label = label
        self.invoke = press
        self.on_release = release
        self.held = False
        rounded(self, 1, 2, width - 1, height - 1, 7, fill="#111416", outline="")
        self.cap = rounded(self, 2, 2, width - 2, height - 4, 7, fill="#35383b", outline="#5e6368")
        self.create_line(8, 4, width - 8, 4, fill="#777e82")
        self.caption = self.create_text(width / 2, height / 2, text=label,
                                        font=("Helvetica", 10, "bold"),
                                        fill="#ed7767" if label in ("X", "GM", "POWER") else "#ecedf0")
        self.focus_ring = self.create_rectangle(1, 1, width - 2, height - 2, outline="#b5c2cb", state="hidden")
        for event in ("<ButtonPress-1>", "<KeyPress-space>", "<KeyPress-Return>"):
            self.bind(event, lambda _: self.push())
        for event in ("<ButtonRelease-1>", "<KeyRelease-space>", "<KeyRelease-Return>"):
            self.bind(event, lambda _: self.lift())
        self.bind("<FocusIn>", lambda _: self.itemconfigure(self.focus_ring, state="normal"))
        self.bind("<FocusOut>", lambda _: self.itemconfigure(self.focus_ring, state="hidden"))

    def push(self):
        if self.held:
            return
        self.held = True
        self.itemconfigure(self.cap, fill="#788795")
        self.move(self.caption, 0, 1)
        self.invoke()

    def lift(self, send=True):
        if self.held:
            self.held = False
            self.itemconfigure(self.cap, fill="#35383b")
            self.move(self.caption, 0, -1)
            if send and self.on_release is not None:
                self.on_release()


class Panel:
    def __init__(self, root, folder, process=None):
        self.root = root
        self.folder = folder
        self.keys = folder / "keys.txt"
        self.keys.touch()
        self.process = process
        self.image = None
        self.frame_stamp = 0
        self.paused = False
        self.status = tk.StringVar(value="Starting CPU emulator")
        self.registers = tk.StringVar(value="")
        self.buttons_down = set()
        self.radio_keys = []

        root.title("FT3DR Firmware Bench")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.configure(bg=BACKGROUND)
        root.resizable(False, False)
        face = tk.Canvas(root, width=480, height=638, bg=BACKGROUND, highlightthickness=0)
        face.pack()
        draw_radio(face)
        self.screen = tk.Canvas(face, width=LCD_WIDTH, height=LCD_HEIGHT, background="#0e1113",
                                highlightthickness=0)
        face.create_window(141, 194, anchor="nw", window=self.screen)
        self.screen.bind("<ButtonPress-1>", self.touch)
        self.screen.bind("<B1-Motion>", self.touch)
        self.screen.bind("<ButtonRelease-1>", lambda _: self.send("TOUCH up"))
        self.image_item = self.screen.create_image(0, 0, anchor="nw")
        self.message_item = self.screen.create_text(LCD_WIDTH // 2, LCD_HEIGHT // 2,
                                                    text="Starting firmware…",
                                                    fill="#d5dde8", font=("Helvetica", 12))
        front_keys = (("BACK", 162, 441, 64), ("DISP", 238, 441, 64), ("BAND", 314, 441, 64),
                      ("X", 147, 475, 55), ("GM", 210, 475, 55), ("A/B", 273, 475, 55), ("V/M", 336, 475, 55))
        for label, x, y, width in front_keys:
            self.add_key(face, label, x, y, width, 29, "#25292c")
        self.add_key(face, "PTT", 55, 219, 58, 82, BACKGROUND)
        self.add_key(face, "MONI", 55, 313, 58, 30, BACKGROUND)
        self.add_key(face, "SQL", 55, 351, 58, 30, BACKGROUND)
        self.add_key(face, "Power (hold)", 50, 413, 63, 30, BACKGROUND, caption="POWER")

        controls = tk.Frame(root, bg=BACKGROUND, padx=12, pady=8)
        controls.pack(fill="x")
        self.pause = ttk.Button(controls, text="Pause", command=self.toggle)
        self.pause.pack(side="right", padx=(5, 0))
        ttk.Button(controls, text="Reset emulator", command=self.start).pack(side="right")
        tk.Label(controls, textvariable=self.status, bg=BACKGROUND, fg="#e0e1e3").pack(anchor="w")
        tk.Label(controls, textvariable=self.registers, bg=BACKGROUND, fg="#aab0b7", font=("Menlo", 9)).pack(anchor="w")
        root.bind("<FocusOut>", lambda _: root.after_idle(self.check_focus))
        if process is None:
            self.start()
        self.refresh()

    def add_key(self, face, label, x, y, width, height, color, caption=None):
        if label == "Power (hold)":
            button = RadioKey(face, caption, width, height, color, lambda: self.send("POWER hold"))
            button.label = label
        else:
            code = KEYS[label]
            button = RadioKey(face, label, width, height, color, lambda: self.press(code), lambda: self.release(code))
        self.radio_keys.append(button)
        face.create_window(x, y, anchor="nw", window=button)

    def check_focus(self):
        if self.root.focus_displayof() is None:
            self.release_all()

    def start(self):
        self.stop()
        self.buttons_down.clear()
        for button in self.radio_keys:
            button.lift(send=False)
        for name in ("lcd.png", "state.json", "trace.txt"):
            (self.folder / name).unlink(missing_ok=True)
        self.keys.write_text("")
        self.paused = False
        self.pause.configure(text="Pause")
        self.frame_stamp = 0
        self.image = None
        self.screen.itemconfigure(self.image_item, image="")
        self.screen.itemconfigure(self.message_item, state="normal", text="Starting firmware…")
        self.status.set("Starting CPU emulator")
        self.registers.set("")
        with (self.folder / "ghidra.log").open("wb") as log:
            self.process = subprocess.Popen(
                [str(ROOT / "run.sh"), "0"], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                env={**os.environ, "FT3DR_LIVE": str(self.folder),
                     "FT3DR_TRACE": str(self.folder / "trace.txt"), "FT3DR_EVENTS": "",
                     "FT3DR_EEPROM": os.environ.get("FT3DR_EEPROM", str(self.folder / "eeprom.bin"))},
                start_new_session=True,
            )

    def send(self, message):
        if self.process is not None and self.process.poll() is None:
            with self.keys.open("a", encoding="ascii") as stream:
                stream.write(message + "\n")

    def press(self, key):
        if key not in self.buttons_down:
            self.buttons_down.add(key)
            self.send(f"{key} down")

    def touch(self, event):
        if self.image is not None and 0 <= event.x < LCD_WIDTH and 0 <= event.y < LCD_HEIGHT:
            self.send(f"TOUCH {event.x * 320 // LCD_WIDTH} {event.y * 240 // LCD_HEIGHT}")

    def release(self, key):
        if key in self.buttons_down:
            self.buttons_down.remove(key)
            self.send(f"{key} up")

    def release_all(self):
        for button in self.radio_keys:
            button.lift()
        self.send("TOUCH up")

    def toggle(self):
        self.paused = not self.paused
        self.send("session pause" if self.paused else "session resume")
        self.pause.configure(text="Resume" if self.paused else "Pause")

    def refresh(self):
        try:
            data = json.loads((self.folder / "state.json").read_text())
        except FileNotFoundError:
            data = None
        if data:
            if data["standby"]:
                status = "Standby"
            elif data["power_held"]:
                status = "Power button held in emulated time"
            elif data["lcd_on"] and data["lcd_writes"]:
                status = "Firmware display active"
            else:
                status = "Firmware running · Waiting for TFT writes"
            if data["main_fault"] or data["sub_fault"]:
                status = "CPU stopped · See the session trace"
            elif data["paused"]:
                status = "Paused"
            self.status.set(status)
            self.registers.set(
                f"MAIN {data['main_pc']}  SUB {data['sub_pc']}  "
                f"SCI {data['main_tx']}/{data['sub_tx']}  TFT {data['lcd_writes']:,}"
            )
            frame = self.folder / "lcd.png"
            if frame.exists() and data["lcd_on"]:
                stamp = frame.stat().st_mtime_ns
                if self.frame_stamp != stamp:
                    self.image = tk.PhotoImage(file=frame).zoom(4).subsample(5)
                    self.screen.itemconfigure(self.image_item, image=self.image)
                    self.screen.itemconfigure(self.message_item, state="hidden")
                    self.frame_stamp = stamp
            elif not data["lcd_on"]:
                self.screen.itemconfigure(self.image_item, image="")
                self.screen.itemconfigure(self.message_item, state="normal")
                self.frame_stamp = 0
        if self.process is not None and self.process.poll() is not None:
            self.status.set(f"CPU process ended · {self.folder / 'ghidra.log'}")
        self.root.after(50, self.refresh)

    def stop(self):
        if self.process is None or self.process.poll() is not None:
            return
        self.send("session stop")
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            self.process.wait(timeout=5)

    def close(self):
        self.stop()
        self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session", type=Path, help="directory for the trace, framebuffer and logs")
    parser.add_argument("--smoke-ms", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    folder = args.session or Path(tempfile.mkdtemp(prefix="ft3dr-panel-"))
    folder = folder.expanduser().resolve()
    folder.mkdir(parents=True, exist_ok=True)
    root = tk.Tk()
    panel = Panel(root, folder)
    if args.smoke_ms:
        root.after(args.smoke_ms, panel.close)
    root.mainloop()


if __name__ == "__main__":
    main()

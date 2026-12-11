#!/usr/bin/env python3
"""Replay stock radio controls in a disposable, already running FT3DR session."""

import argparse
import json
from pathlib import Path
import re
import time


EXERCISES = (
    ("band-select", "AB"), ("band-step", "BAND"), ("memory-mode", "VM"),
    ("vfo-mode", "VM"), ("select-vhf", "AB"), ("squelch", "SQL"), ("monitor", "MONI"),
    ("ptt", "PTT"), ("group-monitor", "GM"), ("wires-x", "X"),
    ("display-mode", "DISP"), ("back", "BACK"),
)


def audit(folder):
    deadline = time.monotonic() + 850
    controls = folder / "keys.txt"
    lcd = folder / "lcd.png"

    def send(*lines):
        with controls.open("a", encoding="ascii") as output:
            output.write("\n".join(lines) + "\n")

    def wait(condition):
        while time.monotonic() < deadline:
            state = folder / "state.json"
            if state.is_file():
                snapshot = json.loads(state.read_bytes())
                if snapshot["main_fault"] or snapshot["sub_fault"]:
                    raise RuntimeError("An emulated processor faulted")
                if condition(snapshot):
                    return snapshot
            time.sleep(0.08)
        raise TimeoutError("The test session did not progress")

    def capture(name):
        data = lcd.read_bytes()
        (folder / f"{name}.png").write_bytes(data)
        return data

    initial = wait(lambda item: item["lcd_on"] and item["lcd_writes"] >= 153_600)
    capture("00-vfo")
    print(f"VFO drawn at {initial['cycle']:,} instructions", flush=True)

    for index, (name, key) in enumerate(EXERCISES, start=1):
        before = wait(lambda item: True)
        previous = lcd.read_bytes()
        send(f"{key} down", f"{key} up")
        after = wait(lambda item: item["cycle"] >= before["cycle"] + 17_000_000)
        changed = capture(f"{index:02d}-{name}") != previous
        print(f"{key:4} {name:15} LCD changed={changed!s:5} "
              f"MAIN serial +{after['main_tx'] - before['main_tx']} "
              f"TFT words +{after['lcd_writes'] - before['lcd_writes']}", flush=True)

    before = wait(lambda item: True)
    send("POWER hold")
    power = wait(lambda item: (item["standby"] and not item["power_held"])
                 or item["cycle"] >= before["cycle"] + 90_000_000)
    print(f"POWER standby={power['standby']} IRQ delta={power['power_irq'] - before['power_irq']}", flush=True)
    woke = False
    if power["standby"] and not power["lcd_on"]:
        send("POWER hold")
        resumed = wait(lambda item: (not item["standby"] and item["lcd_on"]
                       and item["lcd_writes"] > power["lcd_writes"])
                       or item["cycle"] >= power["cycle"] + 90_000_000)
        woke = resumed["lcd_on"] and resumed["power_irq"] == power["power_irq"] + 1
        print(f"POWER wake={woke} IRQ delta={resumed['power_irq'] - power['power_irq']}", flush=True)
    send("session stop")
    trace_path = folder / "trace.txt"
    while time.monotonic() < deadline and not trace_path.is_file():
        time.sleep(0.08)
    trace = trace_path.read_text()
    observed = set(re.findall(r"^([A-Z/]+) at MAIN", trace, re.MULTILINE))
    expected = {key for _, key in EXERCISES} | {"POWER"}
    for name in sorted(expected):
        print(f"{name:4} MAIN GPIO {'sampled' if name in observed else 'unobserved'}", flush=True)
    manifest = json.loads((Path(__file__).resolve().parent.parent / "decoded" / "image-map.json").read_text())
    for chip, info in manifest.items():
        assert f"{chip} SHA-256 {info['image_sha256']}" in trace
    assert "stopped:" not in trace
    print("Both stock firmware image hashes verified", flush=True)
    assert expected <= observed, f"MAIN did not sample {', '.join(sorted(expected - observed))}"
    assert woke, "Stock firmware did not complete the power cycle"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("session", type=Path)
    audit(parser.parse_args().session)

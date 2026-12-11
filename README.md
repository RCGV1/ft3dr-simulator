# FT3DR Firmware Simulator

Run FT3DR MAIN and SUB firmware from reset on your computer. Use the radio’s touchscreen, buttons and dials in the native macOS console, or run the same emulator headless for repeatable traces.

[Download for Apple silicon](https://github.com/RCGV1/ft3dr-simulator/releases/latest) · [Quick start](#quick-start) · [Other ways to run](#other-ways-to-run) · [License](#license)

<p align="center">
  <img src="docs/images/swiftui-console.png" alt="Native macOS simulator with the stock FT3DR LCD showing 145.000 MHz on receiver A and 433.000 MHz on receiver B" width="840">
</p>

## What you can do

- Boot both processors with your own firmware images and see the LCD they render.
- Use the native console’s virtual dials, hardware buttons and touchscreen.
- Exercise modeled radio peripherals and the virtual audio path. Keep firmware logs and virtual EEPROM in a separate directory for each test session.

<details>
<summary>See the firmware-rendered function menu</summary>

<img src="docs/images/firmware-function-menu.png" width="320" height="240" alt="Stock firmware function menu captured after tapping F on the virtual touchscreen, with Scan, Dual Receive and other radio controls">

This frame came from the emulated LCD after tapping **F** on the virtual touchscreen.

</details>

## Quick start

1. Clone this repository and open a terminal in the checkout.
2. Install Java 25, Ghidra 12.2, and the matching H8 and RX processor extensions from [Ghidra-Rare v1.1.0](https://github.com/aleph-void/Ghidra-Rare/releases/tag/v1.1.0). Install both extensions in Ghidra.
3. Supply your own MAIN and SUB flash images. The US v1.02 stock pair used for the screenshots has a 1 MiB MAIN image and a 4 MiB SUB image.

```sh
export GHIDRA_HOME=/path/to/ghidra_12.2_PUBLIC
export JAVA_HOME=/path/to/jdk-25
export FT3DR_MAIN=/path/to/MAIN.bin
export FT3DR_SUB=/path/to/SUB.bin
export FT3DR_WORKSPACE="$PWD"
export FT3DR_SESSION="$(mktemp -d)"
```

Download and unzip the [Apple silicon app](https://github.com/RCGV1/ft3dr-simulator/releases/latest), then launch its executable from the same terminal. Adjust the path to the unzipped app.

```sh
"$HOME/Downloads/FT3DR Simulator.app/Contents/MacOS/FT3DRConsole"
```

The session directory holds the virtual EEPROM, LCD snapshots and firmware logs.

## Other ways to run

| Mode | Command from the checkout |
| --- | --- |
| Build the native console with Swift and the macOS Xcode command-line tools | `emulator/macos/Scripts/package_app.sh` |
| Start the desktop panel with Python and Tk | `python3 emulator/panel.py` |
| Run 6.5 million emulated cycles and write a trace | `./emulator/run.sh 6500000` |
| Check that both firmware images advance from reset | `bash emulator/smoke.sh` |

The headless runner writes to `.local/trace.txt` by default. For a stock LCD frame, let the interactive console run until the display appears or give the headless runner a longer cycle budget.

## License

Original simulator code is [GPL-3.0-only](LICENSE). The vendored RadioFoundry components retain their MIT license and attribution. Ghidra and its processor extensions are separate dependencies. [Third-party notices](THIRD_PARTY.md)

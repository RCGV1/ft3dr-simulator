# FT3DR Firmware Simulator

Run FT3DR MAIN and SUB firmware locally from their reset vectors. The emulator models the LCD and controls, radio peripherals and a virtual audio path. It includes a headless runner, a Tk panel, and a native macOS SwiftUI console. It operates on virtual peripherals and local session files.

## Run

Install Java 25, Ghidra 12.2, and the matching H8 and RX processor extensions from [Ghidra-Rare v1.1.0](https://github.com/aleph-void/Ghidra-Rare/releases/tag/v1.1.0). Install the extensions in Ghidra before starting the runner. Use your own MAIN and SUB flash images. The stock US v1.02 images used for verification are 1 MiB and 4 MiB respectively.

```sh
export GHIDRA_HOME=/path/to/ghidra_12.2_PUBLIC
export JAVA_HOME=/path/to/jdk-25
export FT3DR_MAIN=/path/to/MAIN.bin
export FT3DR_SUB=/path/to/SUB.bin
./emulator/run.sh 6500000
```

On stock firmware, use a longer run or the interactive panel to wait for the first LCD frame. The default trace is `.local/trace.txt`. To use the Tk panel, run `python3 emulator/panel.py`. On macOS with Swift and Xcode command-line tools, build the native console with `emulator/macos/Scripts/package_app.sh`. Launch the app's `Contents/MacOS/FT3DRConsole` executable from the same exported environment. Set `FT3DR_SESSION` to a separate directory to keep a run's state and virtual EEPROM apart.

## Tests

```sh
bash emulator/smoke.sh
```

## License

Original simulator code is GPL-3.0-only. The vendored RadioFoundry components retain their MIT license and attribution. Ghidra and the processor extensions are separately installed dependencies under their respective licenses. Firmware images are supplied by the operator.

The macOS release app is built for Apple silicon. From the source checkout, export `FT3DR_WORKSPACE="$PWD"` along with the firmware and Ghidra variables before running the app executable. The release also includes the corresponding source, and the package script builds it for a locally supported macOS architecture.

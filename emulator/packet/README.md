# RadioFoundry backend for FT3DR simulation

This host adapter uses portable modules from RadioFoundry. The FT3DR
hardware model and display remain local. The original MIT notices,
authors and exact upstream commit accompany the copied modules.
[Upstream](https://github.com/RadioFoundry/RadioFoundry) · [License](vendor/radiofoundry/LICENSE)

## Packet modem

Run `./run.sh` for a real AX.25 over Bell 202 AFSK round trip at 1,200
baud. The test compares bytes after modulation, demodulation, HDLC and
FCS checking, parses the APRS position, and checks a KISS data frame
with both escaped octets. The backend functions consume or produce
48 kHz mono signed PCM. The BLE bench's `local-packet` and
`advertise-packet` modes use that round trip instead of echoing
arbitrary KISS data. There is no RF device or network connection in
the loop.

## Scan

Build the library with `./build-scan.sh /absolute/path/scan.dylib`.
Set `FT3DR_RADIOFOUNDRY_SCAN` to that library when launching the FT3DR
simulator and use the `foundry` firmware pair. The library delegates
dwell, hold, advance, skip and resume to RadioFoundry's scan engine.
The FT3DR guest supplies observations and drives the actual emulated
PLL and LCD. The adapter retains only one scan per simulator process.

DMR framing and data host vectors can be exercised in the pinned
upstream project. FT3DR digital modem, RF timing, and a voice codec
are separate integration dependencies.

# card_emulator_pivot

Kind-A (contactless Type A) bank-card emulator for developers and testers of payment terminals (cVend / CTOS; Android is **UNVERIFIED**). It answers live EMV contactless APDUs from a CardImage XML you load onto the device. Behavior follows the EMV documentation and the image data; missing data is refused, not invented (see `docs/ai/decisions/ADR-0002-docs-pure-no-invent.md`).

## Hardware

| Part | Notes |
|------|-------|
| ESP32-C3 SuperMini | FQBN `esp32:esp32:esp32c3:CDCOnBoot=cdc` |
| PN532 NFC module | SPI mode |
| USB-C | CDC serial to the host |

| PN532 | ESP32-C3 |
|-------|----------|
| SCK | GPIO 4 |
| MISO | GPIO 5 |
| MOSI | GPIO 6 |
| SS | GPIO 7 |
| VCC | 3V3 |
| GND | GND |

## ISO-DEP

The default and supported build uses the **PN532 hardware ISO-DEP** (`CE_SOFT_ISODEP` defaults to `0` in `nfc.cpp`). Soft (host) ISO-DEP exists only as a compile-time alternate for exceptional cases and needs thorough live testing before you rely on it. See `docs/ai/decisions/ADR-0003-isodep-default-hw.md`.

## Setup

Needs `arduino-cli`, Python 3, and the patched Adafruit PN532 library.

```bash
arduino-cli core install esp32:esp32@3.3.11
arduino-cli lib install "Adafruit PN532"@1.3.4 "Adafruit BusIO"@1.17.4
cd ~/Arduino/libraries/Adafruit_PN532
git apply /path/to/card_emulator_pivot/ADAFRUIT_PN532.patch   # required
cd -
python3 -m venv .venv && .venv/bin/pip install pyserial
export PORT=/dev/ttyACM0
PY=.venv/bin/python
```

## Flash

```bash
arduino-cli compile --fqbn esp32:esp32:esp32c3:CDCOnBoot=cdc --build-path build .
arduino-cli upload -p "$PORT" --fqbn esp32:esp32:esp32c3:CDCOnBoot=cdc --input-dir build
```

## Listen, read (load an image), write (emulate)

Run exactly **one** `listen` per serial port. A second one steals the port and garbles logs.

```bash
# Terminal A: keep running (device log + socket)
$PY configurer.py listen --port "$PORT"

# Terminal B: pick an image stem from docs/ai/CURATED_IMAGES.md
XML=card_images/K2_PayPass/<stem>.xml
$PY configurer.py parse --xml "$XML"                 # strict parse check
$PY configurer.py read  --port "$PORT" --xml "$XML"  # load profile onto the device
$PY configurer.py write --port "$PORT"               # emulate; tap the terminal
```

If the port hangs: `pkill -f 'configurer.py listen'; rm -f /tmp/test6_ttyACM0.sock`.

`card_images/K*` directories are gitignored and must exist locally.

## Host tests

```bash
./test/run_tests.sh          # C++ + Python + coverage gates
./test/run_tests.sh --cpp
./test/run_tests.sh --py
```

Host tests prove the engine and parser on the host only. They are not terminal approval.

## Docs

- [docs/ai/CURATED_IMAGES.md](docs/ai/CURATED_IMAGES.md): curated CardImages per kernel (K2-K7) and the live-tap matrix
- [docs/ai/DEVELOPMENT_GUIDE.md](docs/ai/DEVELOPMENT_GUIDE.md): build, flash, serial workflow, tests, soft ISO-DEP alternate build
- [docs/ai/ANDROID_READINESS.md](docs/ai/ANDROID_READINESS.md): Android status (DESIGNED / UNVERIFIED)
- [docs/ai/KNOWN_LIMITATIONS.md](docs/ai/KNOWN_LIMITATIONS.md): known gaps and what cannot be verified
- [docs/ai/README.md](docs/ai/README.md): map of the rest of `docs/ai/`

## Status and limits

- **Android: UNVERIFIED.** No device has been tested; no PASS claim.
- Live results on cVend / CTOS are recorded only from real taps (matrix in `CURATED_IMAGES.md`, blank until filled).
- Not implemented: CVC3 / INS `2A`; RRP (`EA`) uses placeholder timing, not measured RF.
- Out of scope: reader config / CAPK / TMS changes, production host approval, magstripe-only and contact images.

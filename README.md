# card_emulator_pivot — Kind-A multi-terminal test-card kit

**Definition of done:** pick a curated image → load on emulator → run documented op on each **Must** reader (stock) → get documented outcome class / APDU behaviour.

This folder is the product. Do not treat sibling `card_emulator*` trees or the whole `../card_images/` tree as the supported kit.

| Doc | Content |
|-----|---------|
| [docs/01_PRODUCT.md](docs/01_PRODUCT.md) | Product + reader matrix |
| [docs/02_ENGINE_OPTIONS.md](docs/02_ENGINE_OPTIONS.md) | Engine options → soft ISO-DEP decision |
| [docs/03_CURATED_CANDIDATES.md](docs/03_CURATED_CANDIDATES.md) | v1 image list |
| [docs/04_SUPPORT_MATRIX.md](docs/04_SUPPORT_MATRIX.md) | image × reader status |
| [docs/05_FULL_SOLUTION.md](docs/05_FULL_SOLUTION.md) | what FULL means for the 15 |
| [docs/06_ANDROID.md](docs/06_ANDROID.md) | Android DESIGNED / UNVERIFIED + test plan |
| [card_images/](card_images/) | Curated Kind-A images (K2–K7) |
| [test/](test/) | C++ gtest + Python pytest harness |
| [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) | v1 checklist |
| [docs/14_CARDIMAGE_REQUIREMENTS.md](docs/14_CARDIMAGE_REQUIREMENTS.md) | Strict parser CardImage requirements (why mandatory) |

## Hardware

| Part | Notes |
|------|--------|
| ESP32-C3 SuperMini | FQBN `esp32:esp32:esp32c3:CDCOnBoot=cdc` |
| PN532 NFC RFID V3 | SPI jumpers |
| USB-C | CDC serial |

| PN532 | ESP32 |
|-------|-------|
| SCK | GPIO 4 |
| MISO | GPIO 5 |
| MOSI | GPIO 6 |
| SS | GPIO 7 |
| VCC | 3V3 |
| GND | GND |

## Engine (v1)

**ESP32-C3 + PN532 soft ISO-DEP** (Option B in `docs/02_ENGINE_OPTIONS.md`):

- Host-owned ISO-DEP (I-block MI) for R-APDU >253 B — required for Visa large frames and large MC records.
- ATQA `0x04,0x00` + 4-byte UID + SAK `0x20` — CTOS detect (avoid double-size ATQA with 4-byte UID).
- Schemes: Mastercard M/Chip (GEN AC) + Visa qVSDC (GPO cryptogram); Oshchad CRM flags when profile sets them.
- Android: profile/APDU path kept separable — see `docs/06_ANDROID.md` (**UNVERIFIED**).

Adafruit PN532 **1.3.4** + BusIO **1.17.4** + apply `ADAFRUIT_PN532.patch` (only intentional change outside this folder).

## Setup

```bash
cd card_emulator_pivot
arduino-cli core install esp32:esp32@3.3.11
arduino-cli lib install "Adafruit PN532"@1.3.4 "Adafruit BusIO"@1.17.4
# Adafruit lives outside this folder — patch is required:
cd ~/Arduino/libraries/Adafruit_PN532
git apply /path/to/card_emulator_pivot/ADAFRUIT_PN532.patch
cd -
python3 -m venv .venv && .venv/bin/pip install pyserial
export PORT=/dev/ttyACM0
PY=.venv/bin/python
```

## Build / flash

```bash
arduino-cli compile --fqbn esp32:esp32:esp32c3:CDCOnBoot=cdc \
  --build-path build .
arduino-cli upload -p "$PORT" --fqbn esp32:esp32:esp32c3:CDCOnBoot=cdc \
  --input-dir build
```

## Smoke — self-test (two terminals, ONE listen)

**Rule:** exactly one `listen` owns `$PORT`. A second listen (or a leftover from morning)
steals serial bytes → garbled `LOG STATE` lines and `read` hangs after `PARSE ok`.

```bash
# If stuck / garbled / hang after PARSE:
pkill -f 'configurer.py listen'; rm -f /tmp/test6_ttyACM0.sock

# Terminal A — leave running (MCU log + Unix socket)
$PY configurer.py listen --port "$PORT"

# Terminal B — parse → load → emulate
XML=card_images/K2_Mastercard/MC_lab_resign_CDA.xml   # proven Transaction OK on Pin Gen2
# or: XML=card_images/K2_Mastercard/MC_CDA_ARQC_online.xml
$PY configurer.py parse --xml "$XML"
$PY configurer.py read  --port "$PORT" --xml "$XML"   # wait for STATUS OK profile_ok
$PY configurer.py write --port "$PORT"                # wait for STATUS OK mode=write
# Tap stock cVend Pin/Box. listen (A) shows APDU traffic.
```

Visa NonODA (also Transaction OK on Pin Gen2):

```bash
$PY configurer.py read --port "$PORT" --xml \
  card_images/K3_Visa/Visa_plastic_Raif_debit_NonODA.xml
$PY configurer.py write --port "$PORT"
```

Images: [card_images/](card_images/). Matrix: [logs/matrix_pg2/LIVE_APPROVE_REPORT.md](logs/matrix_pg2/LIVE_APPROVE_REPORT.md).

Host/unit tests:

```bash
./test/run_tests.sh          # C++ + Python
./test/run_tests.sh --cpp
./test/run_tests.sh --py
```

## Inventory helper (read-only over `../card_images/`)

```bash
$PY tools/inventory_kind_a.py
# writes tools/out/inventory_summary.md — not a support claim
```

## Process gate

Prove **KA-01** on CTOS + one cVend Gen1 + one cVend Gen2 before expanding brands.  
Then **KA-02** on the same three. Record under `evidence/`. Matrix stays honest (`UNVERIFIED` until then).

## Out of scope

- Reader config / CAPK / TMS changes  
- Guaranteeing all of `../card_images/`  
- Production host approval  
- Android PASS without a device  
- Perfect Layer-3 twinning on PN532  

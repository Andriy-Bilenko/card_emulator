#!/usr/bin/env python3
"""Pack card_images/**/*.xml into T6P5 blobs for the C++ host tests.

usage: pack_images.py <images_dir> <out_dir>
Writes <out_dir>/<stem>.bin for every image that parses (strict parser: images
that raise ValueError are skipped with a note). Kernel subfolders are OK;
blob names stay flat by stem so loadKitBlob("Name") still works.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import card_image_parse as cip  # noqa: E402


def main(argv):
    src, dst = Path(argv[1]), Path(argv[2])
    dst.mkdir(parents=True, exist_ok=True)
    n = 0
    for xml in sorted(src.rglob("*.xml")):
        try:
            blob, _ = cip.load_profile_bytes(xml)
        except ValueError as e:
            print(f"skip {xml.relative_to(src)}: {e}")
            continue
        (dst / (xml.stem + ".bin")).write_bytes(blob)
        n += 1
    print(f"packed {n} blobs into {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

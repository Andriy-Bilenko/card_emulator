from pathlib import Path

import pytest

import card_image_parse as cip

ROOT = Path(__file__).resolve().parent.parent
IMAGES = sorted(
    p for p in (ROOT / "card_images").rglob("*.xml") if p.is_file()
)


def test_images_found():
    assert IMAGES, "card_images/**/*.xml missing"


def test_name_to_tag_card_authentication_related_data():
    assert cip.NAME_TO_TAG["CardAuthenticationRelatedData"] == 0x9F69


@pytest.mark.parametrize("xml", IMAGES, ids=lambda p: p.parent.name + "/" + p.name)
def test_kit_image_parses(xml):
    blob, prof = cip.load_profile_bytes(xml)
    assert blob[:4] == cip.MAGIC
    assert blob[4] == cip.VERSION
    assert len(blob) <= cip.MAX_BLOB
    assert prof.apps
    assert cip.summarize(prof)

"""Kernels 4–7 kit images: RID→kernel, GPO shape, PPSE Kernel ID."""
from pathlib import Path

import pytest

import card_image_parse as cip

ROOT = Path(__file__).resolve().parent.parent
KIT = ROOT / "card_images"


def _rglob(pat: str):
    return sorted(KIT.rglob(pat))


def _kit_xml(name: str) -> Path:
    """Resolve card_images/<K*>/Name.xml (stem or with .xml)."""
    stem = name[:-4] if name.endswith(".xml") else name
    hits = _rglob(f"{stem}.xml")
    assert hits, name
    return hits[0]


K4 = _rglob("Amex_*.xml") + _rglob("COLLIS_Amex_*.xml") + _rglob("GENERATED_Amex_*.xml")
# Deduplicate by path
K4 = sorted(set(K4))
K4_MS = [p for p in K4 if "EP008" in p.name or "EP010" in p.name]
K4_EMV = [p for p in K4 if "_EMV" in p.name or "EMV" in p.name]
K4_ARQC_ONLY = [p for p in K4 if "ARQC_only" in p.name]
K5 = _rglob("JCB_*.xml") + _rglob("COLLIS_JCB_*.xml") + _rglob("GENERATED_JCB_*.xml")
K5 = sorted(set(K5))
K6 = (
    _rglob("Discover_*.xml")
    + _rglob("COLLIS_Discover_*.xml")
    + _rglob("GENERATED_Discover_*.xml")
    + _rglob("DCI_*_kinda.xml")
)
K6 = sorted(set(K6))
K6_MS = [p for p in K6 if cip.load_profile_bytes(p)[1].apps[0].aip == b"\x00\x00"]
K6_EMV = [p for p in K6 if p not in K6_MS]
K7 = _rglob("UP_*.xml") + _rglob("COLLIS_UP_*.xml") + _rglob("GENERATED_UP_*.xml")
K7 = sorted(set(K7))


@pytest.mark.parametrize("xml", K4, ids=lambda p: p.name)
def test_k4_amex_format1_gpo(xml):
    assert len(K4) >= 1
    assert len(K4_MS) + len(K4_EMV) + len(K4_ARQC_ONLY) >= 1
    _, prof = cip.load_profile_bytes(xml)
    a = prof.apps[0]
    assert a.aid[:5] == bytes.fromhex("A000000025")
    assert a.gpo[0] == 0x80
    assert prof.ppse_source == "derived-amex"
    assert b"\x9f\x2a" not in prof.ppse  # FEIG: omit Kernel ID for Amex
    # AIP bytes in Format-1 GPO match CardImage (no parser rewrite).
    assert a.gpo[2:4] == a.aip[:2]
    if "_ARQC_only" in xml.name:
        assert a.gpo[3] & 0x80, "ARQC-only EMV mode byte2 b8"
        assert not (a.gpo[2] & 0x01), "ARQC-only: CDA bit clear"
    elif "_EMV" in xml.name:
        assert a.gpo[3] & 0x80, "EMV-mode AIP byte2 b8"
        assert a.gpo[2] & 0x01, "docs EMV images keep CDA bit"
    elif "EP008" in xml.name or "EP010" in xml.name:
        assert a.gpo[3] == 0x00, "MagStripe-only AIP byte2 b8 clear"


@pytest.mark.parametrize("xml", K5, ids=lambda p: p.name)
def test_k5_jcb_format2_not_dpas(xml):
    assert len(K5) >= 1
    _, prof = cip.load_profile_bytes(xml)
    a = prof.apps[0]
    assert a.aid[:5] == bytes.fromhex("A000000065")
    assert a.gpo[0] == 0x77
    # EMV Format-2: 82 AIP + 94 AFL — not Discover MagStripe (57/5F25/9F08 in GPO)
    assert b"\x82" in a.gpo and b"\x94" in a.gpo
    assert not (b"\x57" in a.gpo and b"\x9f\x6b" in a.gpo)
    assert prof.ppse_source == "derived-jcb"
    assert b"\x9f\x2a\x01\x05" in prof.ppse


@pytest.mark.parametrize("xml", K6_MS, ids=lambda p: p.name)
def test_k6_discover_msd_gpo(xml):
    assert len(K6_MS) >= 1
    _, prof = cip.load_profile_bytes(xml)
    a = prof.apps[0]
    assert a.aid[:5] in (
        bytes.fromhex("A000000152"),
        bytes.fromhex("A000000324"),
    )
    assert a.gpo[0] == 0x77
    # C-6 Fig 3-10 MagStripe: 57 + 5F34 + 5F25 + 9F08 (not invented 9F6B)
    assert b"\x57" in a.gpo
    assert b"\x5f\x34" in a.gpo and b"\x5f\x25" in a.gpo and b"\x9f\x08" in a.gpo
    assert b"\x9f\x6b" not in a.gpo
    assert b"\x94" not in a.gpo
    assert prof.ppse_source == "derived-discover"
    assert b"\x9f\x2a\x01\x06" in prof.ppse
    cpr = [o for o in a.objs if o[0] == 0x9F71 and o[1] == cip.WHERE_GPO]
    assert len(cpr) == 1 and len(cpr[0][2]) == 2 and cpr[0][2] != b"\x00\x00"


@pytest.mark.parametrize("xml", K6_EMV, ids=lambda p: p.name)
def test_k6_discover_emv_gpo(xml):
    assert len(K6_EMV) >= 1
    _, prof = cip.load_profile_bytes(xml)
    a = prof.apps[0]
    assert a.aid[:5] == bytes.fromhex("A000000152")
    assert a.gpo[0] == 0x77
    assert b"\x82" in a.gpo and b"\x94" in a.gpo
    assert b"\x9f\x6b" not in a.gpo
    # Static EMV template is 82|94; live GPO omits 57 when AFL (Table 4-4)
    assert a.aip != b"\x00\x00"
    assert prof.ppse_source == "derived-discover"
    assert b"\x9f\x2a\x01\x06" in prof.ppse


def test_k6_magstripe_bad_eff_aver_lengths_refuse(tmp_path):
    """DOCS-PURE: MagStripe 5F25/9F08 wrong length → refuse (no Collis defaults)."""
    src = _kit_xml("Discover_Card03")
    text = src.read_text()
    bad_eff = tmp_path / "Discover_Card03_badeff.xml"
    bad_eff.write_text(
        text.replace(
            "<ApplicationEffectiveDate>12 01 01</ApplicationEffectiveDate>",
            "<ApplicationEffectiveDate>12 01</ApplicationEffectiveDate>",
        )
    )
    with pytest.raises(ValueError, match="ApplicationEffectiveDate"):
        cip.load_profile_bytes(bad_eff)
    bad_ver = tmp_path / "Discover_Card03_badver.xml"
    bad_ver.write_text(
        text.replace(
            "<ApplicationVersionNumber>00 01</ApplicationVersionNumber>",
            "<ApplicationVersionNumber>00</ApplicationVersionNumber>",
        )
    )
    with pytest.raises(ValueError, match="ApplicationVersionNumber"):
        cip.load_profile_bytes(bad_ver)


@pytest.mark.parametrize("xml", K7, ids=lambda p: p.name)
def test_k7_unionpay_qvsdc_flag(xml):
    assert len(K7) >= 1
    _, prof = cip.load_profile_bytes(xml)
    a = prof.apps[0]
    assert a.aid[:5] == bytes.fromhex("A000000333")
    assert a.gpo[0] == 0x77
    assert a.flags & cip.FLAG_QVSDC, "QuickPass = crypto-in-GPO (C-7)"
    assert a.track2, "C-7 Table 4-3 requires Track2 in GPO"
    assert prof.ppse_source == "derived-unionpay"
    assert b"\x9f\x2a\x01\x07" in prof.ppse


def test_jcb_not_classified_as_dpas():
    """Regression: RID A000000065 must not take Discover MagStripe GPO path."""
    xml = _kit_xml("COLLIS_JCB_TCI_TestCard_A")
    _, prof = cip.load_profile_bytes(xml)
    gpo = prof.apps[0].gpo
    assert gpo[0] == 0x77
    assert b"\x94" in gpo
    assert b"\x9f\x6b" not in gpo


def test_force_aac_kit_flags():
    # Curated tree: FORCE_AAC kit stems may be absent; docs-pure never sets flag.
    for name in (
        "COLLIS_Amex_XP_EP008.xml",
        "COLLIS_JCB_TCI_TestCard_A.xml",
    ):
        _, prof = cip.load_profile_bytes(_kit_xml(name))
        assert not (prof.apps[0].flags & cip.FLAG_FORCE_AAC), name


def test_test2_dci_df3f_storage_data_element():
    """TEST2 Kind-A: DF3F is one live-GPO object; the twin image has none."""
    blob, prof = cip.load_profile_bytes(_kit_xml("DCI_DF3F_v4_kinda"))
    assert blob[4] == cip.VERSION == 10
    a = prof.apps[0]
    assert a.aid == bytes.fromhex("A0000001523010")
    assert a.aip == bytes.fromhex("1100")
    assert a.pan == bytes.fromhex("36070500181806")
    assert a.objs == [
        (0xDF3F, cip.WHERE_GPO, bytes(range(1, 0x73))),
        (0x9F71, cip.WHERE_GPO, bytes.fromhex("007F")),
    ]
    _, prof2 = cip.load_profile_bytes(_kit_xml("DCI_NO_DF3F_v4_kinda"))
    assert prof2.apps[0].objs == [(0x9F71, cip.WHERE_GPO, bytes.fromhex("007F"))]


def test_three_missing_bases_parse():
    """On-device CVM, Amex mobile CVM, and Mastercard relay resistance."""
    _, mc = cip.load_profile_bytes(_kit_xml("GENERATED_MC_MChip_on_device_CVM"))
    a = mc.apps[0]
    assert a.aip == bytes.fromhex("1A80")
    assert (0xDF4B, cip.WHERE_GENAC, bytes.fromhex("000100")) in a.objs
    assert a.rrp == 0
    _, rrp = cip.load_profile_bytes(_kit_xml("GENERATED_MC_MChip_relay_resistance"))
    assert rrp.apps[0].rrp == 1 and rrp.apps[0].aip == bytes.fromhex("1980")
    _, ax = cip.load_profile_bytes(_kit_xml("GENERATED_Amex_XP_EP001_mobile_CVM"))
    assert (0x9F71, cip.WHERE_GENAC, bytes.fromhex("3F0300")) in ax.apps[0].objs
    assert ax.apps[0].aip == bytes.fromhex("1880")

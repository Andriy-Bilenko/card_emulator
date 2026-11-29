"""Unit tests for pure helpers in card_image_parse (no XML needed)."""

import runpy
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import card_image_parse as cip

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- primitives
def test_local():
    assert cip.local("{ns}Tag") == "Tag"
    assert cip.local("Tag") == "Tag"


def test_looks_like_hex():
    assert cip._looks_like_hex("0A:1b 2C\n3d\t4e")
    assert not cip._looks_like_hex("")
    assert not cip._looks_like_hex("  ")
    assert not cip._looks_like_hex("VISA")


def test_parse_hex():
    assert cip.parse_hex(None) == b""
    assert cip.parse_hex("") == b""
    assert cip.parse_hex("VISA CARD") == b""
    assert cip.parse_hex("01 02:03\n04\t05") == bytes([1, 2, 3, 4, 5])
    assert cip.parse_hex("123") == bytes([0x01, 0x23])  # odd length padded


def test_tag_bytes_and_tlv():
    assert cip.tag_bytes(0x57) == b"\x57"
    assert cip.tag_bytes(0x9F02) == b"\x9f\x02"
    assert cip.tlv(0x57, b"\x01") == b"\x57\x01\x01"
    assert cip.tlv(0x57, b"a" * 0x80)[:3] == b"\x57\x81\x80"
    assert cip.tlv(0x57, b"a" * 0x100)[:4] == b"\x57\x82\x01\x00"


def test_parse_tag_text():
    assert cip.parse_tag_text("9F 02") == 0x9F02
    with pytest.raises(ValueError):
        cip.parse_tag_text("")


# ----------------------------------------------------------- TLV tag walker
def test_record_has_tlv_tag():
    f = cip.record_has_tlv_tag
    rec = cip.tlv(0x70, cip.tlv(0x57, b"\x11\x22") + cip.tlv(0x9F07, b"\xc2\x80"))
    assert f(rec, 0x57)
    assert f(rec, 0x9F07)
    assert not f(rec, 0x5A)
    # padding bytes skipped
    assert f(b"\x00\xff" + cip.tlv(0x57, b"\x01"), 0x57)
    # truncated multi-byte tag
    assert not f(b"\x9f", 0x57)
    # truncated length
    assert not f(b"\x57", 0x57)
    # long-form length, truncated
    assert not f(b"\x5a\x82\x01", 0x5A)
    # long-form length, valid
    assert f(b"\x5a\x81\x01\xaa", 0x5A)
    # value overruns buffer
    assert not f(b"\x5a\x05\x01", 0x57)
    # 3-byte tag continuation (high bit set in following byte)
    assert not f(b"\x9f\x82\x01\x00", 0x57)
    # walk reaches end of buffer after tag
    assert not f(b"\x9f\x02\x01\x00\x00\x00", 0x57)


# --------------------------------------------------------------- XML helpers
def _el(xml):
    return ET.fromstring(xml)


def test_find_helpers():
    root = _el("<A xmlns='urn:x'><B>1</B><C/><B>2</B></A>")
    assert cip.find_child(root, "B").text == "1"
    assert cip.find_child(root, "Z") is None
    assert cip.find_text(root, "B") == "1"
    assert cip.find_text(root, "Z") is None
    assert len(cip.children_named(root, "B")) == 2


def test_collect_named_hex_deep():
    root = _el(
        "<K><Tag>11</Tag><Template>22</Template><InjectedData>33</InjectedData>"
        "<A Text='AA BB'/><B Text=''/><C>CC</C><D><E>EE</E></D></K>"
    )
    out = cip.collect_named_hex_deep(root)
    assert out["A"] == b"\xaa\xbb"
    assert out["B"] == b""
    assert out["C"] == b"\xcc"
    assert out["E"] == b"\xee"
    assert "Tag" not in out and "Template" not in out and "D" not in out


def test_collect_named_hex_cpr_all_zero_does_not_clobber():
    """Collis DPAS: real <CPR>80 AB</CPR> must not be clobbered by later 00 00."""
    root = _el("<K><CPR>80 AB</CPR><CPR>00 00</CPR><CPR/></K>")
    out = cip.collect_named_hex_deep(root)
    assert out["CPR"] == bytes.fromhex("80AB")
    dst: dict = {}
    cip._merge_named_hex(dst, {"CPR": bytes.fromhex("80AB")})
    cip._merge_named_hex(dst, {"CPR": bytes.fromhex("0000")})
    assert dst["CPR"] == bytes.fromhex("80AB")
    cip._merge_named_hex(dst, {"ApplicationPriorityIndicator": b"\x01"})
    cip._merge_named_hex(dst, {"ApplicationPriorityIndicator": b"\x00"})
    assert dst["ApplicationPriorityIndicator"] == b"\x00"  # intentional 00 wins
    cip._merge_named_hex(dst, {"CPR": b""})
    assert dst["CPR"] == bytes.fromhex("80AB")  # empty does not clobber


def test_build_from_template_injected_before_after_and_omit():
    node = _el(
        "<T>"
        "<InjectedData Tag='57' Place='Before' Text='DE AD'/>"
        "<InjectedData Place='Before' Text='00'/>"  # no Tag attr: ignored
        "<Tag>57</Tag>"
        "<Tag>5A</Tag>"
        "<Template TemplateTag='A5'><Tag>5A</Tag></Template>"
        "<Template/>"
        "<InjectedData Place='After' Text='BE EF'/>"
        "<InjectedData Place='Before' Text='01'/>"
        "<InjectedData Place='After'/>"
        "</T>"
    )
    vals = {0x57: b"\x01"}
    out = cip.build_from_template(node, vals)
    assert out.startswith(b"\xde\xad\x57\x01\x01\x5a\x00")
    assert out.endswith(b"\xbe\xef")
    out2 = cip.build_from_template(node, vals, omit_empty=True)
    assert b"\x5a\x00" not in out2
    assert b"\xa5" not in out2  # empty inner template dropped


def test_values_from_names():
    vals = cip.values_from_names(
        {"AIP": b"\x19\x80", "Unknown": b"\x01", "AFL": b"", "PDOL": b"\x9f\x02\x06"}
    )
    assert vals == {0x82: b"\x19\x80", 0x9F38: b"\x9f\x02\x06"}


def test_merge_keys():
    assert cip.merge_keys(None, {}) == b""
    keys = _el(
        "<Keys><CAPublicKeyIndex>FA</CAPublicKeyIndex>"
        "<IssuerPublicKeyCertificate>01 02</IssuerPublicKeyCertificate>"
        "<IssuerPublicKeyExponent></IssuerPublicKeyExponent>"
        "<MasterKeyAC>" + "11 " * 16 + "</MasterKeyAC></Keys>"
    )
    vals = {0x90: b"\xff"}
    mk = cip.merge_keys(keys, vals)
    assert mk == b"\x11" * 16
    assert vals[0x8F] == b"\xfa"
    assert vals[0x90] == b"\xff"  # not overridden
    assert 0x9F32 not in vals


def test_usable_rsa_blob():
    assert not cip._usable_rsa_blob(b"\x01" * 63)
    assert not cip._usable_rsa_blob(b"\x01" * (cip.MAX_ICC + 1))
    assert not cip._usable_rsa_blob(b"\x00" * 100)
    assert cip._usable_rsa_blob(b"\x01" * 100)


def _keys(n, d, e=None):
    parts = []
    if n is not None:
        parts.append("<IccPublicModulus>%s</IccPublicModulus>" % n.hex())
    if d is not None:
        parts.append("<IccPrivateKey>%s</IccPrivateKey>" % d.hex())
    if e is not None:
        parts.append("<IccPublicKeyExponent>%s</IccPublicKeyExponent>" % e)
    return _el("<Keys>" + "".join(parts) + "</Keys>")


def test_extract_icc_rsa():
    good = bytes(range(1, 101))
    assert cip.extract_icc_rsa(None) == (b"", b"", b"")
    assert cip.extract_icc_rsa(_keys(good, good)) == (good, good, b"\x03")
    assert cip.extract_icc_rsa(_keys(good, good, "010001"))[2] == b"\x01\x00\x01"
    assert cip.extract_icc_rsa(_keys(good, good, "01000001"))[2] == b"\x00\x00\x01"
    assert cip.extract_icc_rsa(_keys(good, None)) == (b"", b"", b"")
    assert cip.extract_icc_rsa(_keys(good, good[:-1])) == (b"", b"", b"")
    # exponent element present but empty -> default 03
    el = _el(
        "<Keys><IccPublicModulus>%s</IccPublicModulus><IccPrivateKey>%s</IccPrivateKey>"
        "<IccPublicKeyExponent Text=''/></Keys>" % (good.hex(), good.hex())
    )
    assert cip.extract_icc_rsa(el)[2] == b"\x03"


# ----------------------------------------------------------------- AFL / AIP
def test_parse_afl_from_app():
    f = cip.parse_afl_from_app
    assert f(_el("<A><AFL>08 01 01 00</AFL></A>")) == bytes.fromhex("08010100")
    assert f(_el("<A><AFL/></A>")) == b""
    lst = _el(
        "<A><AFLList>"
        "<AFLEntry Text='' Type='qVSDC'/>"
        "<AFLEntry Text='10 01 01 00' Type='MSD'/>"
        "<AFLEntry Text='18 01 01 00' Type='qVSDC'/>"
        "<AFLEntry Text='20 01 01 00' Type='QVSDC_NONODA'/>"
        "</AFLList></A>"
    )
    assert f(lst) == bytes.fromhex("20010100")
    lst = _el(
        "<A><AFLList><AFLEntry Text='10 01 01 00' Type='MSD'/>"
        "<AFLEntry Text='18 01 01 00' Type='Contactless'/></AFLList></A>"
    )
    assert f(lst) == bytes.fromhex("18010100")
    lst = _el("<A><AFLList><AFLEntry Text='10 01 01 00' Type='MSD'/></AFLList></A>")
    assert f(lst) == bytes.fromhex("10010100")
    lst = _el("<A><AFLList><AFLEntry Text=''/></AFLList></A>")
    assert f(lst) == b""


def test_parse_aip_list():
    app = _el(
        "<A><AIPList>"
        "<AIPEntry Text='' Type='qVSDC'/>"
        "<AIPEntry Text='00 00' Type='QVSDC_NONODA'/>"
        "<AIPEntry Text='20 00' Type='qVSDC'/>"
        "<AIPEntry Text='00 80' Type='MSD'/>"
        "</AIPList></A>"
    )
    assert cip.parse_aip_list(app, {"AIP": b"\x7c\x00"}) == (b"\x00\x00", b"\x20\x00")
    app = _el("<A/>")
    assert cip.parse_aip_list(app, {"AIP": b"\x7c\x00"}) == (b"\x7c\x00", b"")
    assert cip.parse_aip_list(app, {}) == (b"", b"")


def test_parse_afl_list_oda():
    assert cip.parse_afl_list_oda(_el("<A/>")) == b""
    app = _el(
        "<A><AFLList><AFLEntry Text='10 01 01 00' Type='MSD'/>"
        "<AFLEntry Text='18 01 01 01' Type='qVSDC'/></AFLList></A>"
    )
    assert cip.parse_afl_list_oda(app) == bytes.fromhex("18010101")
    app = _el("<A><AFLList><AFLEntry Text='10 01 01 00' Type='MSD'/></AFLList></A>")
    assert cip.parse_afl_list_oda(app) == b""


def test_afl_from_records():
    R = cip.Record
    recs = [
        R(1, 1, b"", oda=True),
        R(1, 2, b"", oda=True),
        R(1, 4, b""),  # hole at 3
        R(2, 1, b""),
    ]
    afl = cip.afl_from_records(recs)
    assert afl == bytes.fromhex("08010202" "08040400" "10010100")
    assert cip.afl_from_records([]) == b""
    # Book 3 AFL byte 4: ODA records counted from the entry's first record.
    recs = [R(1, 1, b"", oda=True), R(1, 2, b"", oda=True), R(1, 3, b""), R(1, 4, b"")]
    assert cip.afl_from_records(recs) == bytes.fromhex("08010402")
    # ODA record after a non-ODA one cannot be counted -> new entry, not dropped
    recs = [R(1, 1, b"", oda=True), R(1, 2, b""), R(1, 3, b"", oda=True)]
    assert cip.afl_from_records(recs) == bytes.fromhex("08010201" "08030301")
    recs = [R(1, 1, b""), R(1, 2, b"", oda=True), R(1, 3, b"", oda=True)]
    assert cip.afl_from_records(recs) == bytes.fromhex("08010100" "08020302")


def test_name_to_tag_collis_leaves():
    n = cip.NAME_TO_TAG
    assert [n[x] for x in (
        "PCVC3Track1", "PUNATCTrack1", "NATCTrack1",
        "PCVC3Track2", "PUNATCTrack2", "NATCTrack2",
    )] == [0x9F62, 0x9F63, 0x9F64, 0x9F65, 0x9F66, 0x9F67]
    for x in ("Track1DiscretionaryData", "Track1Data", "Track1"):
        assert n[x] == 0x56
    assert n["LowerConsecutiveOfflineLimit"] == 0x9F14
    assert n["UpperConsecutiveOfflineLimit"] == 0x9F23
    assert n["IssuerScriptTemplate1"] == 0x71
    assert n["CardTransactionQualifiers"] == 0x9F6C  # Visa CTQ
    assert n["CardAuthenticationRelatedData"] == 0x9F69


def test_pan_from_track2():
    f = cip._pan_from_track2
    assert f(bytes.fromhex("4761739001020076D2912201")) == bytes.fromhex("4761739001020076")
    assert f(bytes.fromhex("5413330089600010D2512201114380400F")) == bytes.fromhex(
        "5413330089600010"
    )
    assert f(b"") == b""


def test_kernel_id_for_aid():
    k = cip._kernel_id_for_aid
    assert k(bytes.fromhex("A0000000041010")) == b"\x02"
    assert k(bytes.fromhex("A0000000031010")) == b"\x03"
    assert k(bytes.fromhex("A00000002501")) == b"\x04"
    assert k(bytes.fromhex("A0000000651010")) == b"\x05"
    assert k(bytes.fromhex("A0000001524010")) == b"\x06"
    assert k(bytes.fromhex("A0000003241010")) == b"\x06"  # Diners / US Debit
    assert k(bytes.fromhex("A0000003330101")) == b"\x07"
    assert k(bytes.fromhex("A0000009999999")) == b""
    assert k(b"\xa0") == b""


# -------------------------------------------------------------- builders
def test_build_ppse():
    mc = cip.AppProfile(
        aid=bytes.fromhex("A0000000041010"), label=b"MC", prio=b"\x01"
    )
    amex = cip.AppProfile(
        aid=bytes.fromhex("A00000002501"), label=b"AMEX", prio=b"\x01"
    )
    unk = cip.AppProfile(
        aid=bytes.fromhex("B0000000041010"), label=b"UNK", prio=b"\x01"
    )
    out = cip.build_ppse([mc, amex, unk])
    assert out.endswith(b"\x90\x00")
    assert b"\x9f\x2a\x01\x02" in out
    assert out.count(b"\x9f\x2a") == 1  # amex + unknown omit it
    assert b"MC" in out
    # Missing label → default; single-AID empty prio → default 01
    out_def = cip.build_ppse(
        [cip.AppProfile(aid=bytes.fromhex("A0000000041010"), label=b"", prio=b"")]
    )
    assert cip.DEFAULT_APPLICATION_LABEL in out_def
    assert b"\x87\x01\x01" in out_def
    # Multi-AID with empty prio refuses
    with pytest.raises(ValueError, match="PPSE multi-AID needs ApplicationPriority"):
        cip.build_ppse(
            [
                cip.AppProfile(aid=bytes.fromhex("A0000000041010"), prio=b""),
                cip.AppProfile(aid=bytes.fromhex("A0000000043060"), prio=b"\x02"),
            ]
        )


def test_build_ppse_kernels_5_6_7():
    jcb = cip.AppProfile(
        aid=bytes.fromhex("A0000000651010"), label=b"JCB", prio=b"\x01"
    )
    disc = cip.AppProfile(
        aid=bytes.fromhex("A0000001523010"), label=b"DISC", prio=b"\x01"
    )
    diners = cip.AppProfile(
        aid=bytes.fromhex("A0000003241010"), label=b"USDB", prio=b"\x01"
    )
    up = cip.AppProfile(
        aid=bytes.fromhex("A0000003330101"), label=b"UP", prio=b"\x01"
    )
    out = cip.build_ppse([jcb, disc, diners, up])
    assert b"\x9f\x2a\x01\x05" in out
    assert out.count(b"\x9f\x2a\x01\x06") == 2
    assert b"\x9f\x2a\x01\x07" in out


def test_build_pse_fci():
    a = cip.build_pse_fci(b"1PAY.SYS.DDF01", b"en", b"\x01")
    assert b"\x5f\x2d\x02en" in a and b"\x88\x01\x01" in a
    b = cip.build_pse_fci(b"1PAY.SYS.DDF01", b"", b"")
    assert b"\x5f\x2d" not in b and b"\x88" not in b


def test_build_gpo_and_dpas():
    assert cip.build_gpo(b"\x19\x80", b"\x08\x01\x01\x00", format1=True)[0] == 0x80
    assert cip.build_gpo(b"\x19\x80", b"\x08\x01\x01\x00")[0] == 0x77
    g = cip.build_dpas_ms_gpo(b"\x12\x34")
    assert g[0] == 0x77
    assert b"\x5f\x25" in g and b"\x9f\x08" in g and b"\x9f\x6b" not in g
    with pytest.raises(ValueError):
        cip.build_dpas_ms_gpo(b"")
    with pytest.raises(ValueError):
        cip.build_dpas_ms_gpo(b"\x12\x34", eff_date=b"\x12\x01")
    with pytest.raises(ValueError):
        cip.build_dpas_ms_gpo(b"\x12\x34", app_ver=b"\x00")


# --------------------------------------------------------------- pack_profile
def _prof(**app_kw):
    a = cip.AppProfile(
        aid=bytes.fromhex("A0000000041010"), aid_fci=b"\x6f\x00", gpo=b"\x77\x00"
    )
    for k, v in app_kw.items():
        setattr(a, k, v)
    return cip.Profile(ppse=b"\x6f\x00", pse=b"", apps=[a])


def test_pack_profile_minimal_and_icc():
    blob = cip.pack_profile(_prof())
    assert blob[:4] == b"T6P5"
    n = bytes(range(1, 101))
    blob = cip.pack_profile(
        _prof(flags=cip.FLAG_HAS_ICC, icc_n=n, icc_d=n, icc_e=b"\x03", ctq=b"\x80")
    )
    assert n in blob
    cip.pack_profile(_prof(aip_oda=b"\x20\x00\xff", ffi=b"\x01"))
    p = _prof()
    p.shared_records = [cip.Record(1, 1, b"\x70\x00")]
    cip.pack_profile(p)


def test_pack_profile_errors():
    with pytest.raises(ValueError, match="too large"):
        cip.pack_profile(_prof(pan=b"x" * 256))
    with pytest.raises(ValueError, match="record too long"):
        cip.pack_profile(_prof(records=[cip.Record(1, 1, b"x" * 257)]))
    p = _prof()
    p.shared_records = [cip.Record(1, i, b"") for i in range(cip.MAX_SHARED_REC + 1)]
    with pytest.raises(ValueError, match="shared records"):
        cip.pack_profile(p)
    with pytest.raises(ValueError, match="no applications"):
        cip.pack_profile(cip.Profile())
    p = _prof()
    p.apps = p.apps * (cip.MAX_APPS + 1)
    with pytest.raises(ValueError, match="apps"):
        cip.pack_profile(p)
    recs = [cip.Record(1, i % 250, b"") for i in range(cip.MAX_APP_REC + 1)]
    with pytest.raises(ValueError, match="app records"):
        cip.pack_profile(_prof(records=recs))
    # total > MAX_RECORDS_TOTAL with each app within MAX_APP_REC
    p = _prof(records=[cip.Record(1, i, b"") for i in range(60)])
    p.apps = p.apps * 2
    with pytest.raises(ValueError, match="total records"):
        cip.pack_profile(p)
    # blob larger than MAX_BLOB, using records of max size
    big = [cip.Record(1, i, b"x" * 256) for i in range(40)]
    p = _prof(records=big)
    p.apps = p.apps * 1
    p.shared_records = [cip.Record(2, i, b"x" * 256) for i in range(8)]
    with pytest.raises(ValueError, match="blob"):
        cip.pack_profile(p)


# --------------------------------------------------------- summarize / golden
def test_summarize():
    p = _prof(flags=cip.FLAG_HAS_IMK, prio=b"\x01", aip=b"\x19\x80")
    p.apps[0].records = [cip.Record(1, 1, b"\x70\x00")]
    p.shared_records = [cip.Record(1, 2, b"")]
    s = cip.summarize(p)
    assert "IMK=yes" in s and "SFI1/rec1" in s and "PSE SFI1/rec2" in s


def _golden_profile():
    ssad = bytes([0x93, 0x40]) + b"\x01" * 0x40
    sfi2 = cip.Record(2, 1, b"\x57\x01\x00\x00\x00\x00\x00\x00\x00")
    sfi3 = cip.Record(3, 2, ssad)
    p = _prof(
        aid_fci=cip.tlv(0x9F4D, bytes.fromhex("0B64")),
        records=[sfi2, sfi3],
    )
    p.ppse = bytes.fromhex("8701019F2A0102")
    return p


def test_assert_offlinecam_goldens_ok():
    cip.assert_offlinecam_goldens(_golden_profile())


@pytest.mark.parametrize(
    "mutate,msg",
    [
        (lambda p: setattr(p, "ppse", b""), "PPSE missing"),
        (lambda p: setattr(p.apps[0], "aid_fci", b""), "LogEntry"),
        (lambda p: setattr(p.apps[0], "records", []), "SFI2/rec1"),
        (
            lambda p: setattr(p.apps[0], "records", [p.apps[0].records[0]]),
            "tag 93",
        ),
        (
            lambda p: setattr(
                p.apps[0],
                "records",
                [p.apps[0].records[0], cip.Record(3, 2, b"\x01\x02\x03\x04\x05\x93")],
            ),
            "no 93",
        ),
        (
            lambda p: setattr(
                p.apps[0],
                "records",
                [p.apps[0].records[0], cip.Record(3, 2, b"\x93\x05" + b"\x01" * 5)],
            ),
            "too short",
        ),
    ],
)
def test_assert_offlinecam_goldens_fail(mutate, msg):
    p = _golden_profile()
    mutate(p)
    with pytest.raises(AssertionError, match=msg):
        cip.assert_offlinecam_goldens(p)


# ------------------------------------------------------------------ __main__
def _run_main(argv):
    old = sys.argv
    sys.argv = ["card_image_parse.py"] + argv
    try:
        return runpy.run_path(str(ROOT / "card_image_parse.py"), run_name="__main__")
    finally:
        sys.argv = old


def test_main_ok(capsys):
    _run_main([str(ROOT / "card_images" / "K3_payWave" / "TEST1_VisaElectron.xml")])
    out = capsys.readouterr().out
    assert "profile_bytes=" in out


def test_main_reject(capsys, tmp_path):
    bad = tmp_path / "bad.xml"
    bad.write_text("<ProfilePerso/>")
    with pytest.raises(SystemExit) as e:
        _run_main([str(bad)])
    assert e.value.code == 1
    assert "REJECT" in capsys.readouterr().out


def test_main_offlinecam_golden(capsys):
    src = ROOT / "card_images" / "K2_PayPass" / "MC_repaired_OfflineCAM_04.xml"
    _run_main([str(src)])
    assert "GOLDEN OfflineCAM_04 OK" in capsys.readouterr().out


def test_main_default_path(capsys, monkeypatch):
    # default is card.xml next to the script (absent) -> OSError, not ValueError
    with pytest.raises(OSError):
        _run_main([])

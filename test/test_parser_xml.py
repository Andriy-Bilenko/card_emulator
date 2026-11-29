"""Synthetic CardImage XML tests: error paths and rarely used branches."""

from pathlib import Path

import pytest

import card_image_parse as cip

MC_AID = "A0 00 00 00 04 10 10"
VISA_AID = "A0 00 00 00 03 10 10"


def hexs(n, start=1):
    return " ".join("%02X" % ((start + i) % 255 + 1) for i in range(n))


def app(
    aid=MC_AID,
    typ="MCHIP4",
    aip="18 80",
    afl="08 01 01 00",
    data="",
    data_tag="MCHIPApplicationData",
    keys="",
    rts="",
    extra="",
    label="41 50 50",  # "APP" — 87/5F2D required; 50 optional (default if omitted)
    prio="01",
    lang="65 6E",  # "en"
):
    return (
        '<Application Type="%s">' % typ
        + ("<AID>%s</AID>" % aid if aid is not None else "")
        + ("<AFL>%s</AFL>" % afl if afl is not None else "")
        + keys
        + ("<RecordTemplates>%s</RecordTemplates>" % rts if rts is not None else "")
        + extra
        + "<%s>" % data_tag
        + ("<AIP>%s</AIP>" % aip if aip is not None else "")
        + ("<ApplicationLabel>%s</ApplicationLabel>" % label if label else "")
        + (
            "<ApplicationPriorityIndicator>%s</ApplicationPriorityIndicator>" % prio
            if prio
            else ""
        )
        + ("<LanguagePreference>%s</LanguagePreference>" % lang if lang else "")
        + data
        + "</%s></Application>" % data_tag
    )


def rec(sfi, rn, tags="57", oda="0"):
    inner = "".join("<Tag>%s</Tag>" % t for t in tags.split(","))
    return (
        '<RecordTemplate ShortFileIdentifier="%02X" RecordNumber="%02X" '
        'OfflineDataAuthentication="%s"><Template TemplateTag="70">%s</Template>'
        "</RecordTemplate>" % (sfi, rn, oda, inner)
    )


def card(*apps, root="CardImage", pse="", ppse=""):
    return "<%s>%s%s%s</%s>" % (root, pse, ppse, "".join(apps), root)


def parse(tmp_path, xml):
    p = tmp_path / "t.xml"
    p.write_text(xml)
    return cip.parse_cardimage(Path(p))


def reject(tmp_path, xml, match):
    with pytest.raises(ValueError, match=match):
        parse(tmp_path, xml)


T2 = "<Track2EquivalentData>%s</Track2EquivalentData>" % hexs(16)
PAN = "<ApplicationPAN>47 61 73 90 01 02 00 76</ApplicationPAN>"


# ------------------------------------------------------------ happy paths
def test_minimal_mc_no_recordtemplates_derives_ppse_and_fci(tmp_path):
    p = parse(tmp_path, card(app(rts=None, data=PAN)))
    a = p.apps[0]
    assert p.ppse_source == "derived" and p.flags & cip.FLAG_PPSE_DERIVED
    assert a.aid_fci.startswith(b"\x6f") and a.records == []
    assert a.gpo[0] == 0x77


def test_aid_fci_template_without_6f_root(tmp_path):
    rts = (
        "<FCITemplate>"
        '<Template TemplateTag="A5"><Tag>50</Tag></Template>'
        "</FCITemplate>"
    )
    a = parse(tmp_path, card(app(rts=rts))).apps[0]
    assert a.aid_fci[0] == 0x6F and a.aid_fci.endswith(b"\x90\x00")


def test_records_empty_bare_tag_and_injected(tmp_path):
    rts = (
        '<RecordTemplate ShortFileIdentifier="01" RecordNumber="01"/>'  # empty
        '<RecordTemplate ShortFileIdentifier="01" RecordNumber="02">'
        "<Tag>57</Tag></RecordTemplate>"  # bare tag -> 70 wrapper
        '<RecordTemplate ShortFileIdentifier="0B" RecordNumber="01">'
        '<InjectedData Text="80 02 01 02"/></RecordTemplate>'  # raw bytes
    )
    p = parse(tmp_path, card(app(rts=rts, data=T2)))
    recs = {(r.sfi, r.rec): r.data for r in p.apps[0].records}
    assert (1, 1) not in recs
    assert recs[(1, 2)][0] == 0x70
    assert recs[(11, 1)] == bytes.fromhex("800201029000")


def test_ppse_unusable_falls_back_to_derived(tmp_path):
    for ppse in ("<PPSE/>", "<PPSE><RecordTemplates/></PPSE>"):
        p = parse(tmp_path, card(app(), ppse=ppse))
        assert p.ppse_source == "derived"
        assert p.flags & cip.FLAG_PPSE_DERIVED


def test_ppse_from_xml(tmp_path):
    ppse = (
        "<PPSE><RecordTemplates><FCITemplate>"
        '<Template TemplateTag="6F"><Tag>84</Tag></Template>'
        "</FCITemplate></RecordTemplates></PPSE>"
    )
    p = parse(tmp_path, card(app(), ppse=ppse))
    assert p.ppse_source == "xml" and p.ppse.endswith(b"\x90\x00")


def test_pse_with_templates_and_records(tmp_path):
    pse = (
        "<PSE><DirectoryIdentifier>31 50 41 59 2E 53 59 53 2E 44 44 46 30 31"
        "</DirectoryIdentifier><RecordTemplates><FCITemplate>"
        '<Template TemplateTag="6F"><Tag>84</Tag></Template></FCITemplate>'
        + rec(1, 1, "4F")
        + "</RecordTemplates></PSE>"
    )
    p = parse(tmp_path, card(app(), pse=pse))
    assert p.flags & cip.FLAG_HAS_PSE
    assert len(p.shared_records) == 1
    assert p.pse[0] == 0x6F
    # FCITemplate without a leading 6F template -> wrapped in 6F
    pse2 = (
        "<PSE><RecordTemplates><FCITemplate>"
        '<Template TemplateTag="A5"><Tag>88</Tag></Template>'
        "</FCITemplate></RecordTemplates></PSE>"
    )
    p = parse(tmp_path, card(app(), pse=pse2))
    assert p.pse[0] == 0x6F


def test_pse_without_templates_builds_default(tmp_path):
    p = parse(tmp_path, card(app(), pse="<PSE/>"))
    assert p.pse.endswith(b"\x90\x00") and p.flags & cip.FLAG_HAS_PSE


def test_mc_flags_and_field_truncation(tmp_path):
    data = (
        "<CardHolderName>%s</CardHolderName>" % hexs(30)
        + "<CardAuthenticationRelatedData>%s</CardAuthenticationRelatedData>" % hexs(20)
        + "<CRMPolicy>01</CRMPolicy>"
        + "<IssuerApplicationData>%s</IssuerApplicationData>" % hexs(10)
        + "<ATC>00 05</ATC><PINTryCounter>02</PINTryCounter>"
        + "<CryptogramVersionNumber>10</CryptogramVersionNumber>"
        + "<DerivationKeyIndex>03</DerivationKeyIndex>"
    )
    keys = (
        "<Keys><MasterKeyAC>%s</MasterKeyAC><MasterKeyIDN>%s</MasterKeyIDN></Keys>"
        % (hexs(16), hexs(16, 50))
    )
    a = parse(tmp_path, card(app(data=data, keys=keys))).apps[0]
    assert len(a.cardholder) == cip.MAX_NAME
    assert len(a.card_auth) == cip.MAX_CARD_AUTH
    assert a.flags & cip.FLAG_CRM_OSHCHAD
    assert a.flags & cip.FLAG_HAS_IMK and a.flags & cip.FLAG_HAS_IDN
    assert a.flags & cip.FLAG_HAS_IAD
    assert (a.atc, a.pin_try, a.cvn, a.dki) == (5, 2, 0x10, 3)


@pytest.mark.parametrize(
    "extra",
    [
        "<FORCE_AAC>1</FORCE_AAC>",
        "<Blocked>01</Blocked>",
        "<ApplicationBlocked>1</ApplicationBlocked>",
        "<forceAac>1</forceAac>",
        "<force_aac>1</force_aac>",
    ],
)
def test_force_aac_markers_ignored(tmp_path, extra):
    """DOCS-PURE: kit FORCE_AAC / Blocked markers no longer set CE flag."""
    a = parse(tmp_path, card(app(extra=extra))).apps[0]
    assert not a.flags & cip.FLAG_FORCE_AAC


@pytest.mark.parametrize(
    "extra",
    ["<Blocked>00</Blocked>", "<Blocked/>", "<forceAac>0</forceAac>", "<x/>"],
)
def test_force_aac_markers_off(tmp_path, extra):
    a = parse(tmp_path, card(app(extra=extra))).apps[0]
    assert not a.flags & cip.FLAG_FORCE_AAC


def test_amex_and_dpas_and_sort(tmp_path):
    amex = app(aid="A0 00 00 00 25 01 04 03", typ="EXPRESSPAY", aip="19 00")
    dpas = app(
        aid="A0 00 00 01 52 40 10",
        aip="00 00",
        data=T2
        + "<ApplicationEffectiveDate>12 01 01</ApplicationEffectiveDate>"
        + "<ApplicationVersionNumber>00 01</ApplicationVersionNumber>",
        extra="",
    )
    low = app(data="<ApplicationPriorityIndicator>02</ApplicationPriorityIndicator>")
    p = parse(tmp_path, card(low, amex, dpas))
    assert p.ppse_source == "derived-amex"
    assert [a.prio for a in p.apps][0] == b"\x01"
    am = next(a for a in p.apps if a.aid.startswith(bytes.fromhex("A000000025")))
    # AIP from CardImage unchanged (Collis Expresspay often 19 00).
    assert am.aip == bytes.fromhex("1900") and am.gpo[0] == 0x80
    assert am.gpo[2:4] == bytes.fromhex("1900")
    dp = next(a for a in p.apps if a.aid.startswith(bytes.fromhex("A000000152")))
    assert dp.aip == b"\x00\x00"


def test_amex_mismatched_afl_refuses(tmp_path):
    """DOCS-PURE: L3 AFL with no matching records → refuse (no invent)."""
    rts = rec(1, 1, "57") + rec(1, 3, "5A,5F24")
    amex = app(
        aid="A0 00 00 00 25 01 04 03",
        typ="EXPRESSPAY",
        aip="18 80",
        afl="08 06 06 01 10 05 05 00",  # none of these SFI/rec exist
        data=T2 + PAN,
        rts=rts,
    )
    with pytest.raises(ValueError, match="Amex AFL"):
        parse(tmp_path, card(amex))


def test_dda_cda_bits_passed_through_without_keys(tmp_path):
    # Book 3 Table 41: AIP is not mutated by the parser; no ICC-key gate.
    a = parse(tmp_path, card(app(aip="5C 00"))).apps[0]
    assert a.aip == bytes.fromhex("5C00")
    assert not a.flags & cip.FLAG_HAS_ICC
    a = parse(tmp_path, card(app(aip="58 80"))).apps[0]
    assert a.aip == bytes.fromhex("5880")


def test_visa_ffi_not_injected(tmp_path):
    a = parse(tmp_path, card(visa())).apps[0]
    assert a.ffi == b""
    ffi = "<FormFactorIndicator>01 02 03 04</FormFactorIndicator>"
    a = parse(tmp_path, card(visa(data=T2 + PAN + ffi))).apps[0]
    assert a.ffi == bytes.fromhex("01020304")


def test_track2_derives_pan(tmp_path):
    # PAN present: Track 2 is not consulted.
    t2 = "<Track2EquivalentData>47 61 73 90 01 02 00 76 D2 91 22 01 00 00 00 0F</Track2EquivalentData>"
    a = parse(tmp_path, card(app(data=t2 + PAN.replace("0 76", "0 75")))).apps[0]
    assert a.pan == bytes.fromhex("4761739001020075")
    # PAN missing: derived from track 2 (even digit count)
    a = parse(tmp_path, card(app(data=t2))).apps[0]
    assert a.pan == bytes.fromhex("4761739001020076")
    # odd digit count -> F padded
    t2o = "<Track2EquivalentData>41 11 11 11 11 11 11 1D 25 12 20 1F</Track2EquivalentData>"
    a = parse(tmp_path, card(app(data=t2o))).apps[0]
    assert a.pan == bytes.fromhex("411111111111111F")
    # no separator / non-digit PAN part -> empty
    for bad in ("12 34 56 78", "AB CD EF 12 D1"):
        d = "<Track2EquivalentData>%s</Track2EquivalentData>" % bad
        assert parse(tmp_path, card(app(data=d))).apps[0].pan == b""
    # no track 2 at all
    assert parse(tmp_path, card(app())).apps[0].pan == b""


def test_priority_zero_sorts_last(tmp_path):
    def pr(aid, v):
        d = "<ApplicationPriorityIndicator>%s</ApplicationPriorityIndicator>" % v
        return app(aid=aid, data=d)

    p = parse(
        tmp_path,
        card(
            pr("A0 00 00 00 04 10 10", "00"),
            pr("A0 00 00 00 04 10 11", "03"),
            pr("A0 00 00 00 04 10 12", "01"),
            pr("A0 00 00 00 04 10 13", "02"),
        ),
    )
    assert [a.prio[0] for a in p.apps] == [1, 2, 3, 0]


def test_ppse_xml_lists_all_apps(tmp_path):
    ppse = (
        "<PPSE><RecordTemplates><FCITemplate>"
        '<Template TemplateTag="6F"><Tag>84</Tag>'
        '<Template TemplateTag="A5"><Template TemplateTag="BF0C">'
        '<Template TemplateTag="61"><Tag>4F</Tag><Tag>50</Tag><Tag>87</Tag></Template>'
        '<Template TemplateTag="61"><Tag>4F</Tag></Template>'  # placeholder: dropped
        "</Template></Template></Template></FCITemplate></RecordTemplates></PPSE>"
    )
    a1 = app(aid="A0 00 00 00 04 10 10")
    a2 = app(aid="A0 00 00 00 04 30 60", typ="MAESTRO")
    a3 = app(aid="A0 00 00 00 04 10 11")
    p = parse(tmp_path, card(a1, a2, a3, ppse=ppse))
    assert p.ppse_source == "xml"
    assert p.ppse.count(b"\x61") >= 3
    for a in p.apps:
        assert b"\x4f" + bytes([len(a.aid)]) + a.aid in p.ppse
    assert p.ppse.count(b"\x87\x01\x01") == 3


def test_ppse_xml_multi_app_without_entry_template_derives(tmp_path):
    ppse = (
        "<PPSE><RecordTemplates><FCITemplate>"
        '<Template TemplateTag="6F"><Tag>84</Tag></Template>'
        "</FCITemplate></RecordTemplates></PPSE>"
    )
    p = parse(
        tmp_path,
        card(app(), app(aid="A0 00 00 00 04 30 60"), ppse=ppse),
    )
    assert p.ppse_source == "derived" and p.flags & cip.FLAG_PPSE_DERIVED
    assert p.ppse.count(b"\x61") >= 2


def test_ppse_xml_empty_entry_omitted(tmp_path):
    # Entry template whose tags are all empty is dropped under omit_empty.
    ppse = (
        "<PPSE><RecordTemplates><FCITemplate>"
        '<Template TemplateTag="6F"><Tag>84</Tag>'
        '<Template TemplateTag="61"><Tag>9F2A</Tag></Template>'
        "</Template></FCITemplate></RecordTemplates></PPSE>"
    )
    p = parse(tmp_path, card(app(), ppse=ppse))
    assert p.ppse_source == "xml" and b"\x61" not in p.ppse


def test_collis_new_leaves_reach_records(tmp_path):
    data = (
        "<PCVC3Track1>00 01</PCVC3Track1><PUNATCTrack1>00 02</PUNATCTrack1>"
        "<NATCTrack1>00 03</NATCTrack1><PCVC3Track2>00 04</PCVC3Track2>"
        "<PUNATCTrack2>00 05</PUNATCTrack2><NATCTrack2>00 06</NATCTrack2>"
        "<Track1Data>AA BB</Track1Data>"
        "<LowerConsecutiveOfflineLimit>07</LowerConsecutiveOfflineLimit>"
        "<UpperConsecutiveOfflineLimit>08</UpperConsecutiveOfflineLimit>"
    )
    rts = rec(1, 1, "9F 62,9F 63,9F 64,9F 65,9F 66,9F 67,56,9F 14,9F 23")
    a = parse(tmp_path, card(app(rts=rts, data=data))).apps[0]
    body = a.records[0].data
    for tag, val in (
        ("9F62", "0001"),
        ("9F63", "0002"),
        ("9F64", "0003"),
        ("9F65", "0004"),
        ("9F66", "0005"),
        ("9F67", "0006"),
        ("56", "AABB"),
        ("9F14", "07"),
        ("9F23", "08"),
    ):
        want = bytes.fromhex(tag) + bytes([len(val) // 2]) + bytes.fromhex(val)
        assert want in body, tag


# ------------------------------------------------------------- Visa paths
def visa(afl="08 01 01 00", rts="", data=T2 + PAN, aip="7C 00", extra="", keys=""):
    return app(
        aid=VISA_AID,
        typ="VCPS 2.1",
        aip=aip,
        afl=afl,
        rts=rts,
        data=data,
        data_tag="VISApplicationData",
        extra=extra,
        keys=keys,
    )


def test_visa_afl_all_oda_refuses(tmp_path):
    """DOCS-PURE: ODA-only AFL → no NonODA rows → refuse (no invent)."""
    with pytest.raises(ValueError, match="NonODA AFL"):
        parse(tmp_path, card(visa(afl="08 01 01 01")))


def test_visa_afl_too_short_refuses(tmp_path):
    """DOCS-PURE: truncated AFL → no NonODA rows → refuse."""
    with pytest.raises(ValueError, match="NonODA AFL"):
        parse(tmp_path, card(visa(afl="08", data=PAN)))


def test_visa_short_aip_refuses(tmp_path):
    """DOCS-PURE: qVSDC needs 2-byte AIP from CardImage."""
    with pytest.raises(ValueError, match="AIP"):
        parse(tmp_path, card(visa(aip="7C")))


def test_missing_fci_fields_refuse(tmp_path):
    """Label/lang/prio optional on single-AID; multi-AID requires prio."""
    a = parse(tmp_path, card(app(label=""))).apps[0]
    assert a.label == cip.DEFAULT_APPLICATION_LABEL
    a2 = parse(tmp_path, card(app(lang=""))).apps[0]
    assert a2.aid_fci  # packs with DEFAULT_LANGUAGE_PREFERENCE in FCI
    assert b"en" in a2.aid_fci or bytes.fromhex("656e") in a2.aid_fci
    a3 = parse(tmp_path, card(app(prio=""))).apps[0]
    assert a3.prio == cip.DEFAULT_APPLICATION_PRIORITY
    # Combo / multi-AID: every Application must have 87
    reject(
        tmp_path,
        card(app(prio=""), app(aid="A0 00 00 00 04 30 60", prio="02")),
        "multi-AID CardImage requires ApplicationPriorityIndicator",
    )

def test_visa_keeps_image_nonoda_afl(tmp_path):
    """DOCS-PURE: prefer-AUC filter disabled — keep image NonODA AFL intact."""
    auc = "<ApplicationUsageControl>C2 80</ApplicationUsageControl>"
    ctry = "<IssuerCountryCode>08 40</IssuerCountryCode>"
    rts = (
        rec(1, 1, "57")
        + rec(1, 2, "5F 28,9F 07")
        + rec(1, 3, "5A")
        + rec(1, 4, "8C")
    )
    afl = "08 01 01 00 08 02 02 00 08 03 03 00 08 05 05 00 08 04 04 00"
    a = parse(tmp_path, card(visa(afl=afl, rts=rts, data=T2 + auc + ctry))).apps[0]
    assert a.afl == bytes.fromhex(
        "08010100" "08020200" "08030300" "08050500" "08040400"
    )


def test_visa_no_invent_when_afl_rows_lack_auc(tmp_path):
    """DOCS-PURE: no best-record invent — image NonODA AFL kept as-is."""
    big = "<CardHolderName>%s</CardHolderName>" % hexs(90)
    auc = "<ApplicationUsageControl>C2 80</ApplicationUsageControl>"
    rts = (
        rec(1, 1, "5F 20")
        + rec(1, 2, "9F 07,5F 28")
        + rec(1, 3, "9F 07,5F 28,5F 28")
        + rec(1, 4, "57")
        + rec(1, 6, "5A")
    )
    afl = "08 01 01 00 08 04 04 00 08 06 06 00"
    a = parse(tmp_path, card(visa(afl=afl, rts=rts, data=T2 + big + auc))).apps[0]
    assert a.afl == bytes.fromhex("08010100" "08040400" "08060600")

def test_visa_no_lab_record_injection(tmp_path):
    # SFI1 fully occupied by records containing tag 57 -> no usable AUC record.
    # Nothing is invented: no 700A5F28... record, AFL stays the image's NonODA row.
    rts = "".join(rec(1, i, "57") for i in range(1, 17))
    a = parse(tmp_path, card(visa(rts=rts))).apps[0]
    assert len(a.records) == 16
    assert not any(b"\x5f\x28\x02\x08\x40" in r.data for r in a.records)
    assert a.afl == bytes([0x08, 1, 1, 0])


def test_visa_no_lab_record_when_slot_free_or_used(tmp_path):
    for rts in (rec(1, 1, "57"), rec(1, 1, "57") + rec(1, 5, "57")):
        a = parse(tmp_path, card(visa(rts=rts))).apps[0]
        assert len(a.records) == rts.count("<RecordTemplate ")
        assert a.afl == bytes([0x08, 1, 1, 0])


def test_visa_qvsdc_oda_needs_icc(tmp_path):
    extra = (
        "<AIPList>"
        '<AIPEntry Text="20 00" Type="qVSDC"/>'
        '<AIPEntry Text="00 00" Type="QVSDC_NONODA"/>'
        "</AIPList>"
    )
    reject(tmp_path, card(visa(extra=extra)), "needs ICC key for fDDA")


def test_visa_qvsdc_oda_with_icc(tmp_path):
    n = hexs(100)
    keys = (
        "<Keys><IccPublicModulus>%s</IccPublicModulus><IccPrivateKey>%s</IccPrivateKey>"
        "</Keys>" % (n, n)
    )
    extra = '<AIPList><AIPEntry Text="20 00" Type="qVSDC"/></AIPList>'
    a = parse(tmp_path, card(visa(extra=extra, keys=keys))).apps[0]
    assert a.flags & cip.FLAG_HAS_ICC and a.aip_oda == b"\x20\x00"


# --------------------------------------------------------------- errors
def test_err_root_types(tmp_path):
    reject(tmp_path, card(root="EMVCoL3CardImage"), "EMVCoL3CardImage")
    reject(tmp_path, card(root="ProfilePerso"), "ProfilePerso")
    reject(tmp_path, card(root="Other"), "expected CardImage")


def test_err_no_apps_and_too_many(tmp_path):
    reject(tmp_path, card(), "no Application")
    reject(tmp_path, card(*[app()] * 6), "will not drop")


def test_err_app_aid(tmp_path):
    reject(tmp_path, card(app(aid=None)), "missing AID")
    reject(tmp_path, card(app(aid=hexs(17))), "AID len")


def test_err_missing_aip_and_afl(tmp_path):
    reject(tmp_path, card(app(aip=None)), "missing AIP")
    reject(tmp_path, card(app(afl=None, rts=None)), "missing AFL")


def test_err_too_many_records(tmp_path):
    rts = "".join(rec(1 + i // 16, 1 + i % 16, "57") for i in range(cip.MAX_APP_REC + 1))
    reject(tmp_path, card(app(rts=rts, data=T2)), "app records")


def test_err_gpo_too_long(tmp_path):
    reject(tmp_path, card(app(afl=hexs(100))), "GPO len")


def test_err_gpo_extras_rejected(tmp_path):
    data = T2 + "<GpoExtras>DF 3F 01 01</GpoExtras>"
    reject(tmp_path, card(app(data=data)), "GpoExtras is not a Kind-A")


def test_err_storage_data_element(tmp_path):
    reject(
        tmp_path,
        card(app(data=T2 + "<StorageDataElement>DF 3F 01 01</StorageDataElement>")),
        "not the tag",
    )
    reject(
        tmp_path,
        card(app(data=T2 + "<StorageDataElement>%s</StorageDataElement>" % hexs(cip.MAX_OBJ_VAL + 1))),
        "StorageDataElement len",
    )
    big = hexs(100)
    reject(
        tmp_path,
        card(
            app(
                data=T2
                + "<StorageDataElement>%s</StorageDataElement>" % big
                + "<POSCardholderInteractionInformation>%s</POSCardholderInteractionInformation>" % big
            )
        ),
        "live objects",
    )
    reject(
        tmp_path,
        card(app(data=T2 + "<RelayResistanceSupported>02</RelayResistanceSupported>")),
        "RelayResistanceSupported",
    )


def test_live_objects_round_trip(tmp_path):
    data = (
        T2
        + "<POSCardholderInteractionInformation>00 01 00</POSCardholderInteractionInformation>"
        + "<MobileCVMResults>3F 03 00</MobileCVMResults>"
        + "<RelayResistanceSupported>01</RelayResistanceSupported>"
    )
    plain = parse(tmp_path, card(app(data=T2))).apps[0]
    a = parse(tmp_path, card(app(data=data))).apps[0]
    assert a.gpo == plain.gpo
    assert a.objs == [
        (0xDF4B, cip.WHERE_GENAC, bytes.fromhex("000100")),
        (0x9F71, cip.WHERE_GENAC, bytes.fromhex("3F0300")),
    ]
    assert a.rrp == 1


def test_discover_file_values_join_the_list(tmp_path):
    data = (
        T2
        + "<StorageDataElement>01 02</StorageDataElement>"
        + "<CPR>00 7F</CPR>"
        + "<CardholderVerificationStatus>10</CardholderVerificationStatus>"
    )
    a = parse(
        tmp_path, card(app(aid="A0 00 00 01 52 30 10", data=data))
    ).apps[0]
    assert a.ffi == b""
    assert a.objs == [
        (0xDF3F, cip.WHERE_GPO, bytes.fromhex("0102")),
        (0x9F71, cip.WHERE_GPO, bytes.fromhex("007F")),
        (0x9F50, cip.WHERE_GENAC, bytes.fromhex("10")),
    ]


def test_jcb_verification_status_from_the_file(tmp_path):
    data = T2 + "<CardholderVerificationStatus>10</CardholderVerificationStatus>"
    a = parse(tmp_path, card(app(aid="A0 00 00 00 65 10 10", data=data))).apps[0]
    assert (0x9F50, cip.WHERE_GENAC, b"\x10") in a.objs


def test_err_static_first_answer_rejects_extra_value(tmp_path):
    reject(
        tmp_path,
        card(app(data=T2 + "<StorageDataElement>01 02</StorageDataElement>")),
        "saved first answer",
    )


def test_err_fci_too_long(tmp_path):
    data = "<ApplicationLabel>%s</ApplicationLabel>" % hexs(120)
    reject(tmp_path, card(app(data=data)), "FCI len")


def test_err_record_too_long(tmp_path):
    rts = (
        '<RecordTemplate ShortFileIdentifier="01" RecordNumber="01">'
        '<InjectedData Text="%s"/></RecordTemplate>' % hexs(255)
    )
    reject(tmp_path, card(app(rts=rts)), "record SFI1/1")


@pytest.mark.parametrize(
    "tag,n,msg",
    [
        ("ApplicationPAN", 11, "PAN len"),
        ("CDOL1", 129, "CDOL1 len"),
        ("CDOL2", 129, "CDOL2 len"),
        ("IssuerApplicationData", 49, "IAD len"),
        ("Track2EquivalentData", 21, "Track2 len"),
        ("PDOL", 65, "PDOL len"),
    ],
)
def test_err_field_limits(tmp_path, tag, n, msg):
    data = "<%s>%s</%s>" % (tag, hexs(n), tag)
    reject(tmp_path, card(app(data=data)), msg)


def test_err_ppse_too_long(tmp_path):
    label = "<ApplicationLabel>%s</ApplicationLabel>" % hexs(30)
    apps = [
        app(aid="A0 00 00 00 04 10 1%d" % i, data=label) for i in range(cip.MAX_APPS)
    ]
    reject(tmp_path, card(*apps), "PPSE len")


def test_err_pse_too_long(tmp_path):
    pse = "<PSE><DirectoryIdentifier>%s</DirectoryIdentifier></PSE>" % hexs(210)
    reject(tmp_path, card(app(), pse=pse), "PSE len")


def test_err_pse_records(tmp_path):
    rts = "".join(rec(1, i + 1, "4F") for i in range(cip.MAX_SHARED_REC + 1))
    pse = "<PSE><RecordTemplates>%s</RecordTemplates></PSE>" % rts
    reject(tmp_path, card(app(), pse=pse), "PSE records")

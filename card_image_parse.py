#!/usr/bin/env python3
#
# Copyright (c) 2026 Andrii Bilenko <bilenko.a.uni@gmail.com>.
# All rights reserved.
#

# BY ME TODO: read, understand/clean up

"""Collis CardImage (Type A / Kind A) → T6P5 binary profile for card emulator PICC player.

Strict: no invented AIP/AFL/IAD/AC. Missing required data → ValueError.
ApplicationLabel may be omitted → DEFAULT_APPLICATION_LABEL.
LanguagePreference may be omitted → DEFAULT_LANGUAGE_PREFERENCE ("en").
ApplicationPriorityIndicator: single-AID may omit → DEFAULT_APPLICATION_PRIORITY
(01); multi-AID/Combo must supply 87 on every Application.
"""

# Used by configurer.py and scripts/ (resign, catalog, cam_autopsy, …).
# Caps below must stay in sync with ce_profile.h (CE_MAX_*).

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

MAGIC = b"T6P5"
VERSION = 10  # v6..v9 still unpack on device; new packs are v10 (tag list)
FLAG_HAS_IMK = 0x01
FLAG_HAS_LIVE_AC = 0x02
FLAG_HAS_PSE = 0x04
FLAG_HAS_ICC = 0x08
FLAG_HAS_IAD = 0x10
FLAG_HAS_IDN = 0x40
FLAG_PPSE_DERIVED = 0x20  # profile-level: PPSE synthesized from apps

# Wire / firmware caps — must match ce_profile.h (CE_MAX_*)
MAX_BLOB = 8192
MAX_APPS = 5
MAX_RECORDS_TOTAL = 86
MAX_SHARED_REC = 8
MAX_APP_REC = 72  # Oshchad: 6 AFL + blind SFI5/6/11
MAX_AID = 16
MAX_FCI = 200
MAX_GPO = 100  # stored static GPO (MC); Visa live-builds into CE_MAX_APDU_REC
# Image values copied into a live response. The engine does not switch on the tag.
WHERE_GPO = 0x01
WHERE_GENAC = 0x02
MAX_OBJS = 8
MAX_OBJ_VAL = 160
MAX_OBJ_POOL = 192
# Kind-A element name -> (tag, which live response). Add a row for a new tag.
LIVE_OBJECTS = (
    ("StorageDataElement", 0xDF3F, WHERE_GPO),
    ("CPR", 0x9F71, WHERE_GPO),
    ("CardProcessingRequirements", 0x9F71, WHERE_GPO),
    ("POSCardholderInteractionInformation", 0xDF4B, WHERE_GENAC),
    ("MobileCVMResults", 0x9F71, WHERE_GENAC),
    ("CardholderVerificationStatus", 0x9F50, WHERE_GENAC),
)
MAX_REC = 256  # CE_MAX_APDU_REC; >253 sent via TgSetMetaData chaining
MAX_PAN = 10
MAX_CDOL = 128
MAX_ICC = 256
MAX_IAD = 48
MAX_TRACK2 = 20
MAX_PDOL = 64

# Optional ApplicationLabel (50): distinctive default so missing kit labels are
# obvious on receipt/PPSE (not a silent "APP").
DEFAULT_APPLICATION_LABEL = b"4PPL1C4T10N L4B3L"
# Optional LanguagePreference (5F2D): ISO 639 "en" when CardImage omits it.
DEFAULT_LANGUAGE_PREFERENCE = b"en"
# ApplicationPriorityIndicator (87): default for single-AID images only.
# Multi-AID / Combo must supply 87 on every Application (Book B ordering).
DEFAULT_APPLICATION_PRIORITY = b"\x01"
MAX_NAME = 26
MAX_CARD_AUTH = 16

# App flag: Oshchad-style CRM (CID/IAD from P1+amount) + GET DATA walls
FLAG_CRM_OSHCHAD = 0x20
# App flag: GEN AC always AAC (visible decline demos); app-level only
FLAG_FORCE_AAC = 0x80
# App flag: Visa qVSDC — live TTQ GPO (crypto in GPO, no GEN AC)
FLAG_QVSDC = 0x04

NAME_TO_TAG: Dict[str, int] = {
    "AIP": 0x82,
    "AFL": 0x94,
    "ApplicationCurrencyCode": 0x9F42,
    "ApplicationCurrencyExponent": 0x9F44,
    "ApplicationEffectiveDate": 0x5F25,
    "ApplicationExpirationDate": 0x5F24,
    "ApplicationLabel": 0x50,
    "ApplicationPAN": 0x5A,
    "ApplicationPANSequenceNumber": 0x5F34,
    "ApplicationPANSeqno": 0x5F34,  # MCHIP alias
    "ApplicationPreferredName": 0x9F12,
    "ApplicationPriorityIndicator": 0x87,
    "ApplicationReferenceCurrency": 0x9F3B,
    "ApplicationReferenceCurrencyExponent": 0x9F43,
    "ApplicationUsageControl": 0x9F07,
    "AUC": 0x9F07,  # MCHIP alias
    "ApplicationVersionNumber": 0x9F08,
    "CardholderName": 0x5F20,
    "CardHolderName": 0x5F20,  # MCHIP alias
    "CDOL1": 0x8C,
    "CDOL2": 0x8D,
    "CVMList": 0x8E,
    "DDOL": 0x9F49,
    "IssuerActionCodeDefault": 0x9F0D,
    "IACDefault": 0x9F0D,
    "IssuerActionCodeDenial": 0x9F0E,
    "IACDenial": 0x9F0E,
    "IssuerActionCodeOnline": 0x9F0F,
    "IACOnline": 0x9F0F,
    "IssuerApplicationData": 0x9F10,
    "IssuerCodeTableIndex": 0x9F11,
    "IssuerCountryCode": 0x5F28,
    "IssuerURL": 0x5F50,
    "LanguagePreference": 0x5F2D,
    "LogEntry": 0x9F4D,
    "SDATagList": 0x9F4A,
    "ServiceCode": 0x5F30,
    "SignedStaticApplicationData": 0x93,
    "Track2DiscretionaryData": 0x9F20,
    "Track2EquivalentData": 0x57,
    "PDOL": 0x9F38,
    "CardAuthenticationRelatedData": 0x9F69,
    "CardTransactionQualifiers": 0x9F6C,
    "FormFactorIndicator": 0x9F6E,
    "CAPublicKeyIndex": 0x8F,
    "IssuerPublicKeyCertificate": 0x90,
    "IssuerPublicKeyRemainder": 0x92,
    "IssuerPublicKeyExponent": 0x9F32,
    "IccPublicKeyCertificate": 0x9F46,
    "IccPublicKeyExponent": 0x9F47,
    "IccPublicKeyRemainder": 0x9F48,
    "MagstripeApplicationVersionNumber": 0x9F6C,
    "MagStripeApplicationVersionNumber": 0x9F6C,
    "ApplicationVersionNumberMagstripe": 0x9F6C,
    # --- EMV Book B / Collis leaf names that previously emitted empty tags ---
    # Mastercard Mag-stripe / CVC3 bit maps (Collis MCHIP schema; EMVCo Book B
    # Annex / M/Chip tag registry 9F62..9F67).
    "PCVC3Track1": 0x9F62,
    "PUNATCTrack1": 0x9F63,
    "NATCTrack1": 0x9F64,
    "PCVC3Track2": 0x9F65,
    "PUNATCTrack2": 0x9F66,
    "NATCTrack2": 0x9F67,
    # Track 1 Data (EMV Book B Table A-x: tag 56 = Track 1 Equivalent Data);
    # Collis uses three spellings for the same leaf.
    "Track1DiscretionaryData": 0x56,
    "Track1Data": 0x56,
    "Track1": 0x56,
    # EMV Book 3 Annex A: consecutive offline limits (lower 9F14 / upper 9F23).
    "LowerConsecutiveOfflineLimit": 0x9F14,
    "UpperConsecutiveOfflineLimit": 0x9F23,
    # EMV Book 3 Annex B: Issuer Script Template 1/2 (tags 71/72).
    "IssuerScriptTemplate1": 0x71,
    "IssuerScriptTemplate2": 0x72,
    # NOTE (Visa CTQ vs MC mag-stripe AVN): 9F6C is Visa Card Transaction
    # Qualifiers (CardTransactionQualifiers above, authoritative for Visa).
    # The three Magstripe*VersionNumber aliases also resolve to 9F6C only because
    # the Collis MCHIP schema names MC "Mag-stripe Application Version Number"
    # that way (EMV Book B / M/Chip: 9F6C); they are not Visa CTQ and no other
    # name may be mapped onto 9F6C.
}


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _looks_like_hex(text: str) -> bool:
    """True if text is only hex digits with optional whitespace/colons (not ASCII labels)."""
    cleaned = (
        text.replace("\n", "")
        .replace("\t", "")
        .replace(" ", "")
        .replace(":", "")
    )
    if not cleaned:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in cleaned)


def parse_hex(text: Optional[str]) -> bytes:
    if not text:
        return b""
    # Collis DPAS/etc. put ASCII labels/tracks in named leaves — skip those.
    if not _looks_like_hex(text):
        return b""
    parts = text.replace("\n", " ").replace("\t", " ").replace(":", " ").split()
    out = bytearray()
    for p in parts:
        p = p.strip()
        if not p:  # pragma: no cover (split() never yields empty parts)
            continue
        if len(p) % 2:
            p = "0" + p
        out.extend(bytes.fromhex(p))
    return bytes(out)


def tag_bytes(tag: int) -> bytes:
    if tag <= 0xFF:
        return bytes([tag])
    return bytes([(tag >> 8) & 0xFF, tag & 0xFF])


def tlv(tag: int, value: bytes) -> bytes:
    tb = tag_bytes(tag)
    n = len(value)
    if n < 0x80:
        return tb + bytes([n]) + value
    if n <= 0xFF:
        return tb + bytes([0x81, n]) + value
    return tb + bytes([0x82, (n >> 8) & 0xFF, n & 0xFF]) + value


def record_has_tlv_tag(data: bytes, want: int) -> bool:
    """True if EMV TLV *tag* want appears (not raw byte in RSA blobs)."""

    def walk(buf: bytes) -> bool:
        i = 0
        while i < len(buf):
            if buf[i] in (0x00, 0xFF):
                i += 1
                continue
            if i >= len(buf):  # pragma: no cover (guarded by while condition)
                break
            tag = buf[i]
            i += 1
            if tag & 0x1F == 0x1F:
                if i >= len(buf):
                    break
                tag = (tag << 8) | buf[i]
                i += 1
                while i < len(buf) and (buf[i - 1] & 0x80):
                    tag = (tag << 8) | buf[i]
                    i += 1
            if i >= len(buf):
                break
            ln = buf[i]
            i += 1
            if ln & 0x80:
                n = ln & 0x7F
                if i + n > len(buf):
                    break
                ln = 0
                for _ in range(n):
                    ln = (ln << 8) | buf[i]
                    i += 1
            if tag == want:
                return True
            if i + ln > len(buf):
                break
            if tag in (0x70, 0x77, 0x6F):
                if walk(buf[i : i + ln]):
                    return True
            i += ln
        return False

    return walk(data)


def parse_tag_text(s: str) -> int:
    b = parse_hex(s)
    if not b:
        raise ValueError(f"empty tag text {s!r}")
    v = 0
    for x in b:
        v = (v << 8) | x
    return v


def find_child(parent: ET.Element, name: str) -> Optional[ET.Element]:
    for c in parent:
        if local(c.tag) == name:
            return c
    return None


def find_text(parent: ET.Element, name: str) -> Optional[str]:
    el = find_child(parent, name)
    return el.text if el is not None else None


def children_named(parent: ET.Element, name: str) -> List[ET.Element]:
    return [c for c in parent if local(c.tag) == name]


@dataclass
class Record:
    sfi: int
    rec: int
    data: bytes
    oda: bool = False  # OfflineDataAuthentication from RecordTemplate


@dataclass
class AppProfile:
    aid: bytes = b""
    aid_fci: bytes = b""
    gpo: bytes = b""
    records: List[Record] = field(default_factory=list)
    pan: bytes = b""
    psn: int = 0
    imk_ac: bytes = b""
    mk_idn: bytes = b""
    cdol1: bytes = b""
    cdol2: bytes = b""
    iad: bytes = b""
    atc: int = 1
    pin_try: int = 3
    aip: bytes = b""
    afl: bytes = b""
    flags: int = 0
    label: bytes = b""
    prio: bytes = b"\x01"
    icc_n: bytes = b""
    icc_d: bytes = b""
    icc_e: bytes = b""
    # v7 Visa qVSDC extras (empty for MC)
    track2: bytes = b""
    pdol: bytes = b""
    cardholder: bytes = b""
    ctq: bytes = b""
    ffi: bytes = b""
    cvn: int = 0
    dki: int = 0
    aip_oda: bytes = b""
    afl_oda: bytes = b""
    card_auth: bytes = b""  # 9F69
    objs: List[Tuple[int, int, bytes]] = field(default_factory=list)
    rrp: int = 0  # 1 = answer INS EA (relay resistance)


@dataclass
class Profile:
    ppse: bytes = b""
    pse: bytes = b""
    shared_records: List[Record] = field(default_factory=list)
    apps: List[AppProfile] = field(default_factory=list)
    flags: int = 0
    ppse_source: str = "derived"  # "xml" | "derived"


# Collis often repeats these with a later all-zero stub; keep the real value.
_KEEP_NONZERO_NAMES = frozenset({"CPR", "CardholderVerificationStatus"})


def _merge_named_hex(dst: Dict[str, bytes], src: Dict[str, bytes]) -> None:
    """Merge named hex maps.

    - Empty never clobbers a non-empty value.
    - For CPR (and similar): all-zero never clobbers a prior non-zero
      (Collis DPAS <CPR>80 AB</CPR> then <CPR>00 00</CPR>).
    - Otherwise later non-empty wins (incl. intentional priority 00).
    """
    for name, val in src.items():
        prev = dst.get(name)
        if prev is None:
            dst[name] = val
            continue
        if not val:
            continue  # empty does not clobber
        if (
            name in _KEEP_NONZERO_NAMES
            and prev
            and all(b == 0 for b in val)
            and any(b != 0 for b in prev)
        ):
            continue
        dst[name] = val


def _reject_private_bags(app: ET.Element) -> None:
    """GpoExtras was a private bag. Kind-A stores each value under its own name."""
    for el in app.iter():
        if local(el.tag) == "GpoExtras":
            raise ValueError(
                "GpoExtras is not a Kind-A element; use a named element "
                "(the value only, no tag or length)"
            )


def _includes_own_tag(tag: int, val: bytes) -> bool:
    tb = tag_bytes(tag)
    if len(val) < len(tb) + 1 or not val.startswith(tb):
        return False
    ln = val[len(tb)]
    return ln < 0x80 and len(tb) + 1 + ln == len(val)


def _live_objects(named: Dict[str, bytes]) -> Tuple[List[Tuple[int, int, bytes]], int]:
    """(tag, where, value) from LIVE_OBJECTS, plus the relay-resistance flag."""
    objs: List[Tuple[int, int, bytes]] = []
    pool = 0
    for name, tag, where in LIVE_OBJECTS:
        val = named.get(name, b"")
        if not val:
            continue
        if len(val) > MAX_OBJ_VAL:
            raise ValueError(f"{name} len {len(val)} > {MAX_OBJ_VAL}")
        if _includes_own_tag(tag, val):
            raise ValueError(f"{name} holds the value, not the tag and length")
        if pool + len(val) > MAX_OBJ_POOL:
            raise ValueError(f"live objects {pool + len(val)} > {MAX_OBJ_POOL}")
        pool += len(val)
        objs.append((tag, where, val))
    rrp_b = named.get("RelayResistanceSupported", b"")
    if rrp_b and rrp_b != b"\x01":
        raise ValueError("RelayResistanceSupported must be 01 or omitted")
    return objs, 1 if rrp_b == b"\x01" else 0


def collect_named_hex_deep(parent: ET.Element) -> Dict[str, bytes]:
    """Leaf hex from element text and/or Text= attribute (Collis SSAD etc.).

    DOCS-PURE: never overwrite a non-empty value with empty (Collis often has
    both a filled LanguagePreference and a later empty <LanguagePreference/>).
    ApplicationLabel may be ASCII (not hex) in DPAS/JCB Collis dumps — keep
    those bytes as tag 50 content (Book 3 alphanumeric label), not invent.
    All-zero must not clobber earlier non-zero (Collis DPAS CPR).
    """
    out: Dict[str, bytes] = {}
    for el in parent.iter():
        name = local(el.tag)
        if name in ("Tag", "Template", "InjectedData"):
            continue
        attr_raw = el.attrib.get("Text")
        if attr_raw is not None:
            attr_hex = parse_hex(attr_raw)
            _merge_named_hex(out, {name: attr_hex})
            continue
        if len(el) != 0:
            continue
        text_hex = parse_hex(el.text) if el.text else b""
        if not text_hex and el.text and el.text.strip():
            # Non-hex leaf text (e.g. ApplicationLabel "DPAS MS Mode")
            text_hex = el.text.strip().encode("ascii", errors="replace")
        _merge_named_hex(out, {name: text_hex})
    return out


def build_from_template(
    node: ET.Element,
    values: Dict[int, bytes],
    *,
    omit_empty: bool = False,
    entries: Optional[List[Dict[int, bytes]]] = None,
) -> bytes:
    """Build TLV body; honor Collis InjectedData (raw bytes After/Before tag).

    omit_empty=True: skip primitive tags with no value (FCI/PPSE only). Collis
    ADF FCI often lists empty 9F6E; FEIG Entry Point then returns
    EMPTY_CANDIDATE_LIST (DF8115 …1C) after SELECT. Do not use for records —
    magstripe skeletons may intentionally omit values per tag.

    entries (PPSE only): per-app value overrides. The first Directory Entry
    (TemplateTag 61) child of a parent is the prototype and is emitted once per
    entry; further sibling 61 templates are dropped (they were placeholders).
    """
    # Before-injections keyed by tag int
    before: Dict[int, bytes] = {}
    for child in list(node):
        if local(child.tag) != "InjectedData":
            continue
        if (child.attrib.get("Place") or "After").strip().lower() != "before":
            continue
        t = child.attrib.get("Tag")
        if not t:
            continue
        before[parse_tag_text(t)] = parse_hex(child.attrib.get("Text") or child.text)

    out = bytearray()
    entry_done = False
    for child in list(node):
        name = local(child.tag)
        if (
            entries is not None
            and name == "Template"
            and parse_tag_text(child.attrib.get("TemplateTag", "70")) == 0x61
        ):
            if not entry_done:
                entry_done = True
                for ev in entries:
                    inner = build_from_template(
                        child, {**values, **ev}, omit_empty=omit_empty
                    )
                    if inner or not omit_empty:
                        out.extend(tlv(0x61, inner))
            continue
        if name == "Tag":
            tag = parse_tag_text(child.text or "")
            if tag in before:
                out.extend(before[tag])
            val = values.get(tag, b"")
            if omit_empty and not val:
                continue
            out.extend(tlv(tag, val))
        elif name == "Template":
            ttag = parse_tag_text(child.attrib.get("TemplateTag", "70"))
            inner = build_from_template(
                child, values, omit_empty=omit_empty, entries=entries
            )
            if omit_empty and not inner:
                continue
            out.extend(tlv(ttag, inner))
        elif name == "InjectedData":
            place = (child.attrib.get("Place") or "After").strip().lower()
            raw = parse_hex(child.attrib.get("Text") or child.text)
            if raw and place == "after":
                out.extend(raw)
    return bytes(out)


def values_from_names(named: Dict[str, bytes]) -> Dict[int, bytes]:
    vals: Dict[int, bytes] = {}
    for name, raw in named.items():
        tag = NAME_TO_TAG.get(name)
        if tag is not None and raw:
            vals[tag] = raw
    return vals


def merge_keys(keys_el: Optional[ET.Element], vals: Dict[int, bytes]) -> bytes:
    if keys_el is None:
        return b""
    named = collect_named_hex_deep(keys_el)
    mapping = {
        "CAPublicKeyIndex": 0x8F,
        "IssuerPublicKeyCertificate": 0x90,
        "IssuerPublicKeyRemainder": 0x92,
        "IssuerPublicKeyExponent": 0x9F32,
        "IccPublicKeyCertificate": 0x9F46,
        "IccPublicKeyExponent": 0x9F47,
        "IccPublicKeyRemainder": 0x9F48,
        "SignedStaticApplicationData": 0x93,
    }
    for name, tag in mapping.items():
        if name in named and named[name] and tag not in vals:
            vals[tag] = named[name]
    return named.get("MasterKeyAC", b"")


def _usable_rsa_blob(b: bytes) -> bool:
    if len(b) < 64 or len(b) > MAX_ICC:
        return False
    zeros = sum(1 for x in b if x == 0)
    return zeros < len(b) // 2


def extract_icc_rsa(keys_el: Optional[ET.Element]) -> Tuple[bytes, bytes, bytes]:
    if keys_el is None:
        return b"", b"", b""
    named = collect_named_hex_deep(keys_el)
    n = named.get("IccPublicModulus") or named.get("IccPublicKeyModulus") or b""
    d = named.get("IccPrivateKey") or b""
    e = named.get("IccPublicKeyExponent") or b"\x03"
    if not _usable_rsa_blob(n) or not _usable_rsa_blob(d):
        return b"", b"", b""
    if len(n) != len(d):
        return b"", b"", b""
    if not e:  # pragma: no cover (e defaults to 03 above)
        e = b"\x03"
    if len(e) > 3:
        e = e[-3:]
    return n, d, e


def parse_afl_from_app(app: ET.Element) -> bytes:
    afl = parse_hex(find_text(app, "AFL"))
    if afl:
        return afl
    aflist = find_child(app, "AFLList")
    if aflist is not None:
        preferred = None
        non_oda = None
        first = None
        for e in children_named(aflist, "AFLEntry"):
            raw = parse_hex(e.attrib.get("Text") or e.text)
            if not raw:
                continue
            if first is None:
                first = raw
            typ = (e.attrib.get("Type") or "").upper().replace(" ", "")
            if typ in ("QVSDC_NONODA", "NONODA"):
                non_oda = raw
            elif preferred is None and any(
                x in typ
                for x in ("QVSDC", "VSDC", "CONTACTLESS", "CL", "PAYPASS", "PAYWAVE")
            ):
                preferred = raw
        # Prefer exact NonODA before substring qVSDC (avoids picking ODA AFL)
        return non_oda or preferred or first or b""
    return b""


def parse_aip_list(app: ET.Element, named: Dict[str, bytes]) -> Tuple[bytes, bytes]:
    """Return (aip_default/nonoda, aip_oda)."""
    aip = named.get("AIP", b"")
    aip_oda = b""
    aip_list = None
    for c in app.iter():
        if local(c.tag) == "AIPList":
            aip_list = c
            break
    if aip_list is not None:
        for e in children_named(aip_list, "AIPEntry"):
            raw = parse_hex(e.attrib.get("Text") or e.text)
            if not raw:
                continue
            typ = (e.attrib.get("Type") or "").upper().replace(" ", "")
            if typ in ("QVSDC_NONODA", "NONODA"):
                aip = raw
            elif typ == "QVSDC" and "NON" not in typ:
                aip_oda = raw
    return aip, aip_oda


def parse_afl_list_oda(app: ET.Element) -> bytes:
    aflist = find_child(app, "AFLList")
    if aflist is None:
        return b""
    for e in children_named(aflist, "AFLEntry"):
        typ = (e.attrib.get("Type") or "").upper().replace(" ", "")
        if typ == "QVSDC":
            return parse_hex(e.attrib.get("Text") or e.text)
    return b""


def afl_from_records(records: List[Record]) -> bytes:
    """Build AFL (tag 94 value) from present records.

    - One entry per contiguous record run (do not span holes — READ would 6A83).
    - Byte4 (EMV Book 3 Table 33 / 10.2): number of records, *starting with the
      record in byte 2*, that participate in offline data authentication. ODA
      records are therefore counted as the consecutive ODA records at the start
      of the entry; a run is split where an ODA record follows a non-ODA record
      so no ODA record is ever left uncounted (and never counted out of order).
    - EMV: ODA entries must appear *first* in the AFL (before non-ODA reads).
    """
    by_sfi: Dict[int, List[Record]] = {}
    for r in records:
        by_sfi.setdefault(r.sfi, []).append(r)

    def runs_for(oda_only: Optional[bool]) -> bytes:
        """oda_only True=ODA runs, False=non-ODA, None=all."""
        chunk = bytearray()
        for sfi in sorted(by_sfi):
            recs = sorted(by_sfi[sfi], key=lambda x: x.rec)
            if oda_only is None:
                filtered = recs
            else:  # pragma: no cover (only runs_for(None) is used)
                filtered = [r for r in recs if r.oda is oda_only]
            i = 0
            while i < len(filtered):
                j = i
                while (
                    j + 1 < len(filtered)
                    and filtered[j + 1].rec == filtered[j].rec + 1
                    and not (filtered[j + 1].oda and not filtered[j].oda)
                ):
                    j += 1
                first = filtered[i].rec
                last = filtered[j].rec
                oda_n = 0
                while i + oda_n <= j and filtered[i + oda_n].oda:
                    oda_n += 1
                chunk.append((sfi & 0x1F) << 3)
                chunk.append(first & 0xFF)
                chunk.append(last & 0xFF)
                chunk.append(oda_n & 0xFF)
                i = j + 1
        return bytes(chunk)

    # Collis Amex XP Card 03 keeps natural SFI/rec order (ODA may sit mid-AFL).
    # Do not reorder ODA-first — that diverges from gold Expresspay AFL.
    return runs_for(None)


def _kernel_id_for_aid(aid: bytes) -> bytes:
    """EMV CL Entry Point Kernel Identifier (tag 9F2A) from RID."""
    if len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000004"):
        return b"\x02"  # Kernel 2 Mastercard
    if len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000003"):
        return b"\x03"  # Kernel 3 Visa
    if len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000025"):
        return b"\x04"  # Kernel 4 Amex Expresspay
    if len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000065"):
        return b"\x05"  # Kernel 5 JCB
    if len(aid) >= 5 and aid[:5] in (
        bytes.fromhex("A000000152"),
        bytes.fromhex("A000000324"),
    ):
        return b"\x06"  # Kernel 6 Discover / Diners
    if len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000333"):
        return b"\x07"  # Kernel 7 UnionPay QuickPass
    return b""


# Common Amex contactless AIDs seen on EU/FEIG terminals (Collis 010403 often absent).
_AMEX_PPSE_AIDS = (
    bytes.fromhex("A00000002501"),
    bytes.fromhex("A000000025010402"),
    bytes.fromhex("A000000025010701"),
    bytes.fromhex("A000000025010403"),
)


def build_ppse(apps: List[AppProfile]) -> bytes:
    entries = bytearray()
    multi = len(apps) > 1
    for a in apps:
        # Label optional; priority required for multi-AID, else default 01.
        label = a.label or DEFAULT_APPLICATION_LABEL
        prio = a.prio
        if not prio:
            if multi:
                raise ValueError(
                    "PPSE multi-AID needs ApplicationPriorityIndicator (87) "
                    "on every application"
                )
            prio = DEFAULT_APPLICATION_PRIORITY
        aids = [a.aid]
        # Only advertise AIDs we can SELECT (extra PPSE AIDs → 6A82 then abort).
        # Pin matches long Expresspay AIDs via PPSE directory + ASI.
        for i, aid in enumerate(aids):
            entry = tlv(0x4F, aid) + tlv(0x50, label) + tlv(0x87, bytes([prio[0]]))
            # Omit 9F2A for Amex: FEIG candidate filter aborted with 9F2A=04 present.
            # MC/Visa keep Kernel ID when not Amex.
            if not (len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000025")):
                kid = _kernel_id_for_aid(aid)
                if kid:
                    entry += tlv(0x9F2A, kid)
            entries.extend(tlv(0x61, entry))
    bf0c = tlv(0xBF0C, bytes(entries))
    a5 = tlv(0xA5, bf0c)
    fci = tlv(0x6F, tlv(0x84, b"2PAY.SYS.DDF01") + a5)
    return fci + b"\x90\x00"


def build_pse_fci(dir_id: bytes, lang: bytes, sfi: bytes) -> bytes:
    a5 = bytearray()
    if lang:
        a5.extend(tlv(0x5F2D, lang))
    if sfi:
        a5.extend(tlv(0x88, sfi))
    a5.extend(tlv(0x9F11, b"\x01"))
    fci = tlv(0x6F, tlv(0x84, dir_id) + tlv(0xA5, bytes(a5)))
    return fci + b"\x90\x00"


def build_gpo(aip: bytes, afl: bytes, *, format1: bool = False) -> bytes:
    """Build GPO R-APDU.

    format1=True → tag 80 | AIP || AFL (Amex Expresspay Collis XP Card 03).
    format1=False → tag 77 | 82 AIP | 94 AFL (MC/Visa).
    """
    if format1:
        return tlv(0x80, aip + afl) + b"\x90\x00"
    body = tlv(0x82, aip) + tlv(0x94, afl)
    return tlv(0x77, body) + b"\x90\x00"


def build_dpas_ms_gpo(
    track2: bytes,
    *,
    aip: bytes = b"\x00\x00",
    psn: int = 0,
    eff_date: bytes = b"\x12\x01\x01",
    app_ver: bytes = b"\x00\x01",
) -> bytes:
    """Discover/D-PAS MagStripe-mode static GPO template (Format 2).

    Book C-6 Fig 3-10 (no AFL): 57, 5F34, 5F25, 9F08. Live GPO also adds
    Fig 3-9 mandatory 9F36/9F10/9F27/9F71 via buildDpasGpo. Tag 9F6B is not
    in C-6 Fig 3-10 / Table 4-4 — do not invent it.
    """
    if not track2:
        raise ValueError("D-PAS MagStripe GPO needs Track2EquivalentData")
    if len(eff_date) != 3:
        raise ValueError("ApplicationEffectiveDate must be 3 bytes")
    if len(app_ver) != 2:
        raise ValueError("ApplicationVersionNumber must be 2 bytes")
    body = (
        tlv(0x82, aip)
        + tlv(0x57, track2)
        + tlv(0x5F34, bytes([psn & 0xFF]))
        + tlv(0x5F25, eff_date)
        + tlv(0x9F08, app_ver)
    )
    return tlv(0x77, body) + b"\x90\x00"


def build_aid_fci(
    app: ET.Element,
    aid: bytes,
    vals: Dict[int, bytes],
    label: bytes,
    prio: bytes,
    lang: bytes,
) -> bytes:
    rt = find_child(app, "RecordTemplates")
    fci_tpl = find_child(rt, "FCITemplate") if rt is not None else None
    if fci_tpl is not None and any(
        local(c.tag) in ("Template", "InjectedData") for c in fci_tpl
    ):
        vals = dict(vals)
        vals[0x84] = aid
        vals.setdefault(0x50, label)
        vals.setdefault(0x87, prio)
        vals.setdefault(0x5F2D, lang)
        vals.setdefault(0x9F12, label)
        vals.setdefault(0x9F11, b"\x01")
        body = build_from_template(fci_tpl, vals, omit_empty=True)
        if body.startswith(b"\x6F"):
            return body + b"\x90\x00"
        return tlv(0x6F, body) + b"\x90\x00"
    a5 = (
        tlv(0x50, label)
        + tlv(0x5F2D, lang)
        + tlv(0x87, prio)
        + tlv(0x9F11, b"\x01")
        + tlv(0x9F12, label)
    )
    return tlv(0x6F, tlv(0x84, aid) + tlv(0xA5, a5)) + b"\x90\x00"


def parse_records(rt: Optional[ET.Element], vals: Dict[int, bytes]) -> List[Record]:
    out: List[Record] = []
    if rt is None:
        return out
    for rec_t in children_named(rt, "RecordTemplate"):
        sfi = int(rec_t.attrib.get("ShortFileIdentifier", "0"), 16)
        recn = int(rec_t.attrib.get("RecordNumber", "0"), 16)
        oda_raw = (rec_t.attrib.get("OfflineDataAuthentication") or "0").strip()
        oda = oda_raw not in ("", "0", "00")
        body = build_from_template(rec_t, vals)
        if not body:
            continue
        # Tag/Template skeletons need a 70 wrapper; raw InjectedData (e.g. log
        # SFI 11 format-1 records starting with 80) is stored byte-exact.
        has_struct = any(local(c.tag) in ("Tag", "Template") for c in rec_t)
        if has_struct and not body.startswith(b"\x70"):
            body = tlv(0x70, body)
        out.append(Record(sfi, recn, body + b"\x90\x00", oda=oda))
    return out


def _template_tag(node: ET.Element) -> int:
    return parse_tag_text(node.attrib.get("TemplateTag", "70"))


def _ppse_entry_vals(a: AppProfile) -> Dict[int, bytes]:
    """Directory Entry (tag 61) values for one app (EMV Book B 4.3.2 / Table 3)."""
    # DOCS-PURE: no invent APP/01 — parse already requires label/prio.
    return {
        0x4F: a.aid,
        0x50: a.label,
        0x87: a.prio,
        0x9F12: a.label,
    }


def parse_ppse_xml(ppse_el: ET.Element, apps: List[AppProfile]) -> bytes:
    """Build PPSE FCI from XML PPSE templates when present.

    EMV Book B 4.3.2: the PPSE FCI (BF0C) carries one Directory Entry (61) per
    application. The Collis 61 template is used as the prototype and emitted once
    per app (in the order of ``apps``). If the template has no 61 entry and more
    than one app exists it cannot expand: raise ValueError so the caller rebuilds
    via build_ppse.
    """
    rt = find_child(ppse_el, "RecordTemplates")
    vals: Dict[int, bytes] = {0x84: b"2PAY.SYS.DDF01"}
    if apps:
        vals.update(_ppse_entry_vals(apps[0]))
    if rt is not None:
        ft = find_child(rt, "FCITemplate")
        if ft is not None and any(
            local(c.tag) in ("Template", "InjectedData") for c in ft
        ):
            has_entry = any(
                local(e.tag) == "Template" and _template_tag(e) == 0x61
                for e in ft.iter()
            )
            if has_entry:
                entries = [_ppse_entry_vals(a) for a in apps]
            elif len(apps) > 1:
                raise ValueError("PPSE FCITemplate has no Directory Entry (61)")
            else:
                entries = None
            body = build_from_template(ft, vals, omit_empty=True, entries=entries)
            fci = body if body.startswith(b"\x6F") else tlv(0x6F, body)
            return fci + b"\x90\x00"
    raise ValueError("PPSE present but no usable FCITemplate")


def _pan_from_track2(track2: bytes) -> bytes:
    """BCD PAN (tag 5A form, right-padded with F) from Track 2 Equivalent Data (57).

    EMV Book 3 Table 36: 57 = PAN, 'D' separator, YYMM, service code, discretionary
    data. Returns b"" when there is no separator or the PAN part is not all digits.
    """
    digits = track2.hex().upper().split("D", 1)
    if len(digits) != 2 or not digits[0].isdigit():
        return b""
    pan_digits = digits[0]
    if len(pan_digits) % 2:
        pan_digits += "F"
    return bytes.fromhex(pan_digits)


def parse_one_app(app: ET.Element, *, require_prio: bool = False) -> AppProfile:
    aid = parse_hex(find_text(app, "AID"))
    if not aid:
        raise ValueError("Application missing AID")
    if len(aid) > MAX_AID:
        raise ValueError(f"AID len {len(aid)} > {MAX_AID}")

    named: Dict[str, bytes] = {}
    for c in app:
        name = local(c.tag)
        if name.endswith("ApplicationData") or name in (
            "PersistentData",
            "TransientData",
        ):
            _merge_named_hex(named, collect_named_hex_deep(c))
        if name in ("PersistentData", "TransientData"):
            for sub in c:
                _merge_named_hex(named, collect_named_hex_deep(sub))

    for c in app.iter():
        if local(c.tag).endswith("ApplicationData"):
            _merge_named_hex(named, collect_named_hex_deep(c))

    _reject_private_bags(app)
    objs, rrp = _live_objects(named)

    vals = values_from_names(named)
    keys_el = find_child(app, "Keys")
    imk = merge_keys(keys_el, vals)
    icc_n, icc_d, icc_e = extract_icc_rsa(keys_el)
    mk_idn = b""
    if keys_el is not None:
        kn = collect_named_hex_deep(keys_el)
        cand = kn.get("MasterKeyIDN") or b""
        if len(cand) == 16:
            mk_idn = cand

    aip, aip_oda = parse_aip_list(app, named)
    # Prefer AIPList (qVSDC NonODA/ODA) over contact PersistentData AIP (often
    # 7C00) — Book C-3 contactless AIP must not be clobbered by contact bits.
    aip = aip or vals.get(0x82) or named.get("AIP", b"")
    if not aip:
        raise ValueError(f"AID={aid.hex().upper()}: missing AIP (will not invent)")

    # Label / language optional with defaults. Priority: required for multi-AID
    # (require_prio); single-AID defaults to DEFAULT_APPLICATION_PRIORITY.
    label = vals.get(0x50) or named.get("ApplicationLabel") or b""
    prio = vals.get(0x87) or named.get("ApplicationPriorityIndicator") or b""
    lang = vals.get(0x5F2D) or named.get("LanguagePreference") or b""
    if not label:
        label = DEFAULT_APPLICATION_LABEL
    if not prio:
        if require_prio:
            raise ValueError(
                f"AID={aid.hex().upper()}: multi-AID CardImage requires "
                "ApplicationPriorityIndicator (87) on every Application"
            )
        prio = DEFAULT_APPLICATION_PRIORITY
    if not lang:
        lang = DEFAULT_LANGUAGE_PREFERENCE

    # Ensure PDOL reaches FCI template builder when present
    pdol = vals.get(0x9F38) or named.get("PDOL", b"")
    if pdol:
        vals[0x9F38] = pdol

    rt = find_child(app, "RecordTemplates")
    records = parse_records(rt, vals)
    if len(records) > MAX_APP_REC:
        raise ValueError(f"app records {len(records)} > {MAX_APP_REC}")

    # Prefer Collis TPO / named AFL over app-level <AFL> (DPAS app AFL often
    # includes MagStripe SFI1 → duplicate tag 57 vs TPO EMV AFL; Book C-6).
    # DOCS-PURE: do not invent AFL from RecordTemplates when CardImage omits AFL.
    afl = named.get("AFL", b"") or vals.get(0x94) or parse_afl_from_app(app) or b""
    afl_oda = parse_afl_list_oda(app)

    track2_early = vals.get(0x57) or named.get("Track2EquivalentData", b"")

    aid_fci = build_aid_fci(app, aid, vals, label, prio, lang)
    app_type = (app.attrib.get("Type") or "").upper()
    is_amex = (
        "EXPRESSPAY" in app_type
        or "AMEXAPPLICATIONDATA" in "".join(local(c.tag).upper() for c in app)
        or (len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000025"))
    )
    # Kernel 6 Discover/Diners MagStripe-mode GPO (Track2 in GPO). JCB RID
    # A000000065 is Kernel 5 — EMV-mode Format-2 GPO + GEN AC, not DPAS MSD.
    is_dpas = len(aid) >= 5 and aid[:5] in (
        bytes.fromhex("A000000152"),
        bytes.fromhex("A000000324"),
    )
    is_visa = (
        "VCPS" in app_type
        or "QVSDC" in app_type
        or "VISAPPLICATIONDATA" in "".join(local(c.tag).upper() for c in app)
        or (len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000003"))
    )
    is_unionpay = len(aid) >= 5 and aid[:5] == bytes.fromhex("A000000333")
    # Discover, Visa, and UnionPay build the first answer at tap time and copy
    # the shared list onto it. Mastercard, Amex, and JCB send the saved answer.
    # A list entry aimed at that saved answer would be dropped with no error.
    live_first_answer = is_dpas or is_visa or is_unionpay
    if not live_first_answer:
        for _tag, where, _val in objs:
            if where & WHERE_GPO:
                raise ValueError(
                    f"AID={aid.hex().upper()}: put this value inside the saved "
                    "first answer or a record"
                )
    # AIP (incl. Amex CDA / EMV-mode bits) is passed through untouched
    # (EMV Book 3 Table 41 / Expresspay CardImage). No FEIG-specific rewrite —
    # terminal CAM/CDA edges are resolved after device testing (resign / image).
    # Amex Expresspay gold scripts use GPO Format 1 (tag 80), not 77.
    # D-PAS MagStripe mode (C-6): Collis AIP 0000 / empty AFL — Track2 in GPO.
    # Always-Online MagStripe (AIP e.g. 11 00, no AFL) also uses MS GPO shape.
    # EMV-mode Discover (AIP≠0000 + AFL) uses Format-2 82|94 like other kernels.
    dpas_magstripe = bool(
        is_dpas
        and track2_early
        and (
            (len(aip) >= 2 and aip[0] == 0x00 and aip[1] == 0x00)
            or not afl
        )
    )
    if not afl and not dpas_magstripe:
        raise ValueError(
            f"AID={aid.hex().upper()}: missing AFL (will not invent from records)"
        )
    if dpas_magstripe:
        aip = aip if len(aip) >= 2 else b"\x00\x00"
        psn_early = (vals.get(0x5F34) or b"\x00")[0]
        # DOCS-PURE: 5F25/9F08 from CardImage only (C-6 Fig 3-10).
        # Was: `or b"\x12\x01\x01"` / `or b"\x00\x01"` and coerce wrong lengths
        # to those defaults so MagStripe static GPO always built on incomplete
        # Collis DPAS MS images.
        eff = vals.get(0x5F25) or named.get("ApplicationEffectiveDate") or b""
        aver = vals.get(0x9F08) or named.get("ApplicationVersionNumber") or b""
        # if len(eff) != 3:
        #     eff = b"\x12\x01\x01"
        # if len(aver) != 2:
        #     aver = b"\x00\x01"
        if len(eff) != 3:
            raise ValueError(
                "D-PAS MagStripe needs ApplicationEffectiveDate (5F25, 3 B)"
            )
        if len(aver) != 2:
            raise ValueError(
                "D-PAS MagStripe needs ApplicationVersionNumber (9F08, 2 B)"
            )
        gpo = build_dpas_ms_gpo(
            track2_early, aip=aip, psn=psn_early, eff_date=eff, app_ver=aver
        )
    elif is_visa or is_unionpay:
        # Static GPO: AIP + NonODA AFL from image (oda count byte == 0).
        # DOCS-PURE: no invent AIP 0020 / AFL 08030300.
        # Was: aip_online = aip if len>=2 else b"\x00\x20"; if no NonODA rows,
        # afl_online = afl[:4] or b"\x08\x03\x03\x00".
        if len(aip) < 2:
            raise ValueError("qVSDC/UP GPO needs AIP from CardImage")
        aip_online = aip
        afl_online = b""
        for i in range(0, len(afl) - 3, 4):
            if afl[i + 3] == 0:
                afl_online += afl[i : i + 4]
        # if not afl_online:
        #     afl_online = afl[:4] if len(afl) >= 4 else b"\x08\x03\x03\x00"
        if not afl_online and not is_unionpay:
            raise ValueError(
                "qVSDC NonODA GPO needs NonODA AFL rows in CardImage"
            )
        # DOCS-PURE: disabled AFL prefer/invent-from-records (not Book C-3).
        # Was: when Track2 present, drop AFL rows that only restate 57 and prefer
        # short 5F28/9F07 records; else invent AFL from smallest AUC/country
        # record. Useful for Pin Gen2 UNKNOWN_TECH with fat Collis AFLs.
        # def _has_auc_country(blob: bytes) -> bool:
        #     return record_has_tlv_tag(blob, 0x5F28) or record_has_tlv_tag(
        #         blob, 0x9F07
        #     )
        # if track2_early and records:
        #     prefer = b""
        #     ... (prefer filter + invent best AUC record) ...
        aip = aip_online
        afl = afl_online
        gpo = build_gpo(aip, afl, format1=False)
    else:
        # Amex Format-1: drop AFL rows whose SFI/rec are not in the image
        # (L3 AFL pasted onto Kind-A records → READ 6A83 → Try Another Interface).
        if is_amex and records:
            have = {(r.sfi, r.rec) for r in records}
            kept = b""
            for i in range(0, len(afl) - 3, 4):
                sfi = afl[i] >> 3
                st, en = afl[i + 1], afl[i + 2]
                if all((sfi, rec) in have for rec in range(st, en + 1)):
                    kept += afl[i : i + 4]
            if kept:
                afl = kept
            else:
                # DOCS-PURE: do not invent AFL from records when image AFL empty.
                # Was: afl = afl_from_records(records) so Amex GPO still had AFL.
                # raise rather than synthesize.
                raise ValueError(
                    "Amex AFL entries must reference records present in CardImage"
                )
        gpo = build_gpo(aip, afl, format1=is_amex)

    for name, blob, lim in (
        ("FCI", aid_fci, MAX_FCI),
        ("GPO", gpo, MAX_GPO),
    ):
        if len(blob) > lim:
            raise ValueError(f"{name} len {len(blob)} > {lim}")
    for r in records:
        if len(r.data) > MAX_REC:
            raise ValueError(
                f"record SFI{r.sfi}/{r.rec} len {len(r.data)} > {MAX_REC}"
            )

    pan = vals.get(0x5A, b"")
    if not pan:
        # EMV Book 3 Annex A / Book B: Track 2 Equivalent Data (57) =
        # PAN 'D' expiry... ; derive the BCD PAN (5A, F-padded) for the profile.
        pan = _pan_from_track2(track2_early)
    if len(pan) > MAX_PAN:
        raise ValueError(f"PAN len {len(pan)} > {MAX_PAN} (will not truncate)")
    psn_b = vals.get(0x5F34, b"\x00")
    psn = psn_b[0] if psn_b else 0
    cdol1 = vals.get(0x8C, b"")
    if len(cdol1) > MAX_CDOL:
        raise ValueError(f"CDOL1 len {len(cdol1)} > {MAX_CDOL}")
    cdol2 = vals.get(0x8D, b"")
    if len(cdol2) > MAX_CDOL:
        raise ValueError(f"CDOL2 len {len(cdol2)} > {MAX_CDOL}")

    iad = vals.get(0x9F10) or named.get("IssuerApplicationData", b"")
    if len(iad) > MAX_IAD:
        raise ValueError(f"IAD len {len(iad)} > {MAX_IAD}")

    atc_b = named.get("ATC", b"\x00\x01")
    atc = int.from_bytes(atc_b[:2].ljust(2, b"\x00"), "big") or 1
    pin_try_b = named.get("PINTryCounter", b"\x03")
    pin_try = pin_try_b[0] if pin_try_b else 3

    track2 = vals.get(0x57) or named.get("Track2EquivalentData", b"")
    if len(track2) > MAX_TRACK2:
        raise ValueError(f"Track2 len {len(track2)} > {MAX_TRACK2}")
    if len(pdol) > MAX_PDOL:
        raise ValueError(f"PDOL len {len(pdol)} > {MAX_PDOL}")
    cardholder = vals.get(0x5F20) or named.get("CardHolderName") or named.get(
        "CardholderName", b""
    )
    if len(cardholder) > MAX_NAME:
        cardholder = cardholder[:MAX_NAME]
    ctq = vals.get(0x9F6C) or named.get("CardTransactionQualifiers", b"")
    ffi = vals.get(0x9F6E) or named.get("FormFactorIndicator", b"")
    # FFI (9F6E) comes from the image only; absent -> stays empty (no 20700000
    # injection for Visa).
    card_auth = named.get("CardAuthenticationRelatedData", b"")
    if len(card_auth) > MAX_CARD_AUTH:
        card_auth = card_auth[:MAX_CARD_AUTH]
    cvn_b = named.get("CryptogramVersionNumber", b"")
    cvn = cvn_b[0] if cvn_b else 0
    dki_b = named.get("DerivationKeyIndex", b"")
    dki = dki_b[0] if dki_b else 0

    flags = 0
    if len(imk) == 16:
        flags |= FLAG_HAS_IMK | FLAG_HAS_LIVE_AC
    if icc_n and icc_d:
        flags |= FLAG_HAS_ICC
    if iad:
        flags |= FLAG_HAS_IAD
    if len(mk_idn) == 16:
        flags |= FLAG_HAS_IDN
    crm = named.get("CRMPolicy", b"")
    if crm in (b"\x01", b"01") or crm.upper() == b"OSHCHAD":
        flags |= FLAG_CRM_OSHCHAD

    # DOCS-PURE: CE_FLAG_FORCE_AAC no longer set from CardImage (kit demo flag,
    # not EMVCo CRM). Was: Collis <Blocked>/<ForceAac>/FORCE_AAC filename → flag
    # so engine forced CID=AAC. Useful for decline demos without host; runtime
    # already ignores the flag — stop plumbing it so images are docs-only.
    # app_xml = ET.tostring(app, encoding="utf-8", method="xml") or b""
    # if (b"FORCE_AAC" in app_xml or ...): flags |= FLAG_FORCE_AAC
    # for el in app.iter(): Blocked / forceaac → FLAG_FORCE_AAC

    if is_visa or is_unionpay:
        flags |= FLAG_QVSDC
        # qVSDC / QuickPass: crypto in GPO, no GEN AC (Book C-3 / C-7).

    # AIP DDA/CDA bits are passed through from the image (EMV Book 3 Table 41);
    # no ICC-key gate here: INTERNAL AUTHENTICATE / CDA GEN AC fail on the device
    # when keys are absent.
    if (flags & FLAG_QVSDC) and aip_oda and (aip_oda[0] & 0x20) and not (
        flags & FLAG_HAS_ICC
    ):
        raise ValueError(
            f"AID={aid.hex().upper()}: qVSDC ODA AIP needs ICC key for fDDA"
        )

    return AppProfile(
        aid=aid,
        aid_fci=aid_fci,
        gpo=gpo,
        records=records,
        pan=pan,
        psn=psn,
        imk_ac=imk if len(imk) == 16 else b"",
        mk_idn=mk_idn,
        cdol1=cdol1,
        cdol2=cdol2,
        iad=iad,
        atc=atc,
        pin_try=pin_try,
        aip=aip,
        afl=afl,
        flags=flags,
        label=label,
        prio=prio,
        icc_n=icc_n,
        icc_d=icc_d,
        icc_e=icc_e,
        track2=track2,
        pdol=pdol,
        cardholder=cardholder,
        ctq=ctq[:2] if ctq else b"",
        ffi=ffi[:4] if ffi else b"",
        cvn=cvn,
        dki=dki,
        aip_oda=aip_oda[:2] if aip_oda else b"",
        afl_oda=afl_oda,
        card_auth=card_auth,
        objs=objs,
        rrp=rrp,
    )


def _u8_blob(buf: bytearray, blob: bytes, what: str) -> None:
    if len(blob) > 255:
        raise ValueError(f"{what} too large for u8 length")
    buf.append(len(blob))
    buf.extend(blob)


def _u16_rec(buf: bytearray, r: Record) -> None:
    if len(r.data) > MAX_REC:
        raise ValueError("record too long")
    buf.append(r.sfi & 0xFF)
    buf.append(r.rec & 0xFF)
    buf.extend(struct.pack(">H", len(r.data)))
    buf.extend(r.data)


def pack_profile(p: Profile) -> bytes:
    buf = bytearray()
    buf.extend(MAGIC)
    buf.append(VERSION)
    buf.append(p.flags & 0xFF)
    _u8_blob(buf, p.ppse, "PPSE")
    _u8_blob(buf, p.pse, "PSE")

    if len(p.shared_records) > MAX_SHARED_REC:
        raise ValueError(f"shared records {len(p.shared_records)} > {MAX_SHARED_REC}")
    buf.append(len(p.shared_records))
    for r in p.shared_records:
        _u16_rec(buf, r)

    if not p.apps:
        raise ValueError("no applications")
    if len(p.apps) > MAX_APPS:
        raise ValueError(f"apps {len(p.apps)} > {MAX_APPS}")
    buf.append(len(p.apps))

    total_rec = len(p.shared_records)
    for a in p.apps:
        total_rec += len(a.records)
        buf.append(a.flags & 0xFF)
        _u8_blob(buf, a.aid, "AID")
        _u8_blob(buf, a.aid_fci, "AID FCI")
        _u8_blob(buf, a.gpo, "GPO")
        if len(a.records) > MAX_APP_REC:
            raise ValueError(f"app records > {MAX_APP_REC}")
        buf.append(len(a.records))
        for r in a.records:
            _u16_rec(buf, r)
        _u8_blob(buf, a.pan, "PAN")
        buf.append(a.psn & 0xFF)
        imk = a.imk_ac if len(a.imk_ac) == 16 else bytes(16)
        buf.extend(imk)
        mk_idn = a.mk_idn if len(a.mk_idn) == 16 else bytes(16)
        buf.extend(mk_idn)
        _u8_blob(buf, a.cdol1, "CDOL1")
        _u8_blob(buf, a.cdol2, "CDOL2")
        _u8_blob(buf, a.iad, "IAD")
        buf.extend(struct.pack(">H", a.atc & 0xFFFF))
        buf.append(a.pin_try & 0xFF)
        if a.flags & FLAG_HAS_ICC:
            _u8_blob(buf, a.icc_n, "ICC N")
            _u8_blob(buf, a.icc_d, "ICC D")
            _u8_blob(buf, a.icc_e, "ICC E")
        else:
            buf.append(0)
            buf.append(0)
            buf.append(0)
        # v7 Visa qVSDC extras (MC apps write empty lengths)
        _u8_blob(buf, a.track2, "Track2")
        _u8_blob(buf, a.pdol, "PDOL")
        _u8_blob(buf, a.cardholder, "Cardholder")
        ctq = a.ctq[:2].ljust(2, b"\x00") if a.ctq else bytes(2)
        ffi = a.ffi[:4].ljust(4, b"\x00") if a.ffi else bytes(4)
        buf.extend(ctq)
        buf.extend(ffi)
        buf.append(a.cvn & 0xFF)
        buf.append(a.dki & 0xFF)
        _u8_blob(buf, a.aip_oda[:2] if a.aip_oda else b"", "AIP_ODA")
        _u8_blob(buf, a.afl_oda, "AFL_ODA")
        _u8_blob(buf, a.card_auth, "CardAuth")
        buf.append(len(a.objs) & 0xFF)
        for tag, where, val in a.objs:
            buf.append((tag >> 8) & 0xFF)
            buf.append(tag & 0xFF)
            buf.append(where & 0xFF)
            buf.append(len(val) & 0xFF)
            buf.extend(val)
        buf.append(a.rrp & 0xFF)

    if total_rec > MAX_RECORDS_TOTAL:
        raise ValueError(f"total records {total_rec} > {MAX_RECORDS_TOTAL}")
    if len(buf) > MAX_BLOB:
        raise ValueError(f"blob {len(buf)} > {MAX_BLOB}")
    return bytes(buf)


def parse_cardimage(path: Path) -> Profile:
    root = ET.parse(path).getroot()
    rtag = local(root.tag)
    if rtag == "EMVCoL3CardImage":
        raise ValueError("EMVCoL3CardImage not supported (Type B / L3 script)")
    if rtag == "ProfilePerso":
        raise ValueError("ProfilePerso not supported (pointer only)")
    if rtag != "CardImage":
        raise ValueError(f"root is {rtag}, expected CardImage")

    app_els = children_named(root, "Application")
    if not app_els:
        # Book B: Kind-A CTLS needs ≥1 ADF. Empty PPSE directory is REFUSE
        # (ledger S5) — not a supported pack/smoke path.
        raise ValueError("no Application (magstripe-only or empty CardImage)")
    if len(app_els) > MAX_APPS:
        raise ValueError(f"apps {len(app_els)} > {MAX_APPS} (will not drop extras)")

    multi = len(app_els) > 1
    apps: List[AppProfile] = [
        parse_one_app(el, require_prio=multi) for el in app_els
    ]

    def prio_key(a: AppProfile) -> int:
        # EMV Book B 4.3.2 (tag 87): 0 = no priority assigned -> sorts last;
        # otherwise 1 (highest) .. ascending.
        p = a.prio[0] if a.prio else 0
        return p if p else 0x100

    apps.sort(key=prio_key)

    shared: List[Record] = []
    pse_fci = b""
    flags = 0
    pse_el = find_child(root, "PSE")
    if pse_el is not None:
        dir_id = parse_hex(find_text(pse_el, "DirectoryIdentifier")) or b"1PAY.SYS.DDF01"
        lang = b"en"
        pse_rt = find_child(pse_el, "RecordTemplates")
        pse_vals: Dict[int, bytes] = {
            0x84: dir_id,
            0x5F2D: lang,
            0x88: b"\x01",
            0x9F11: b"\x01",
        }
        if apps:
            pse_vals[0x4F] = apps[0].aid
            # DOCS-PURE: no invent APP/01 into PSE when app label/prio missing.
            if apps[0].label:
                pse_vals[0x50] = apps[0].label
                pse_vals[0x9F12] = apps[0].label
            if apps[0].prio:
                pse_vals[0x87] = apps[0].prio
        if pse_rt is not None:
            ft = find_child(pse_rt, "FCITemplate")
            if ft is not None and any(local(c.tag) == "Template" for c in ft):
                body = build_from_template(ft, pse_vals, omit_empty=True)
                pse_fci = (
                    body if body.startswith(b"\x6F") else tlv(0x6F, body)
                ) + b"\x90\x00"
            shared = parse_records(pse_rt, pse_vals)
        if not pse_fci:
            pse_fci = build_pse_fci(dir_id, lang, b"\x01")
        flags |= FLAG_HAS_PSE

    if len(shared) > MAX_SHARED_REC:
        raise ValueError(f"PSE records {len(shared)} > {MAX_SHARED_REC}")

    ppse_source = "derived"
    ppse_el = find_child(root, "PPSE")

    def _rid(a: AppProfile) -> bytes:
        return a.aid[:5] if len(a.aid) >= 5 else b""

    has_amex = any(_rid(a) == bytes.fromhex("A000000025") for a in apps)
    has_jcb = any(_rid(a) == bytes.fromhex("A000000065") for a in apps)
    has_discover = any(
        _rid(a) in (bytes.fromhex("A000000152"), bytes.fromhex("A000000324"))
        for a in apps
    )
    has_unionpay = any(_rid(a) == bytes.fromhex("A000000333") for a in apps)
    # K4–K7: prefer derived PPSE. Amex XML often injects empty 9F38/5F2D (FEIG
    # Kernel 4 aborts); Discover Collis PPSE sometimes ships wrong 9F2A=03;
    # JCB/UP XML PPSE omit Kernel ID — Entry Point needs RID→kernel via 9F2A
    # (Amex still omits 9F2A inside build_ppse for FEIG candidate filter).
    if has_amex or has_jcb or has_discover or has_unionpay:
        ppse = build_ppse(apps)
        if has_amex:
            ppse_source = "derived-amex"
        elif has_jcb:
            ppse_source = "derived-jcb"
        elif has_discover:
            ppse_source = "derived-discover"
        else:
            ppse_source = "derived-unionpay"
        flags |= FLAG_PPSE_DERIVED
    elif ppse_el is not None:
        try:
            ppse = parse_ppse_xml(ppse_el, apps)
            ppse_source = "xml"
        except ValueError:
            ppse = build_ppse(apps)
            ppse_source = "derived"
            flags |= FLAG_PPSE_DERIVED
    else:
        ppse = build_ppse(apps)
        flags |= FLAG_PPSE_DERIVED

    if len(ppse) > MAX_FCI:
        raise ValueError(f"PPSE len {len(ppse)} > {MAX_FCI}")
    if pse_fci and len(pse_fci) > MAX_FCI:
        raise ValueError(f"PSE len {len(pse_fci)} > {MAX_FCI}")

    return Profile(
        ppse=ppse,
        pse=pse_fci,
        shared_records=shared,
        apps=apps,
        flags=flags,
        ppse_source=ppse_source,
    )


def summarize(p: Profile) -> str:
    lines = [
        f"apps={len(p.apps)} shared_rec={len(p.shared_records)} flags=0x{p.flags:02X} "
        f"PPSE={p.ppse_source}",
        f"ppse_len={len(p.ppse)} pse_len={len(p.pse)}",
    ]
    for i, a in enumerate(p.apps):
        lines.append(
            f"  [{i}] AID={a.aid.hex().upper()} AIP={a.aip.hex().upper()} "
            f"rec={len(a.records)} IMK={'yes' if a.flags & FLAG_HAS_IMK else 'no'} "
            f"ICC={'yes' if a.flags & FLAG_HAS_ICC else 'no'} "
            f"IAD={'yes' if a.flags & FLAG_HAS_IAD else 'no'} "
            f"prio={a.prio.hex().upper()}"
        )
        for r in a.records:
            lines.append(f"      SFI{r.sfi}/rec{r.rec} len={len(r.data)}")
    for r in p.shared_records:
        lines.append(f"  PSE SFI{r.sfi}/rec{r.rec} len={len(r.data)}")
    return "\n".join(lines)


def load_profile_bytes(xml_path: Path) -> Tuple[bytes, Profile]:
    p = parse_cardimage(xml_path)
    return pack_profile(p), p


def assert_offlinecam_goldens(prof: Profile) -> None:
    """Hard checks for OfflineCAM_04 Collis semantics."""
    ppse = prof.ppse
    if bytes.fromhex("8701019F2A0102") not in ppse:
        raise AssertionError(
            f"PPSE missing Kernel ID 9F2A after 87: {ppse.hex().upper()}"
        )
    fci = prof.apps[0].aid_fci
    if bytes.fromhex("9F4D020B64") not in fci:
        raise AssertionError(
            f"AID FCI missing LogEntry 9F4D020B64: {fci.hex().upper()}"
        )
    # SFI2/rec1 pads + SFI3/rec2 SSAD
    sfi2 = next((r for r in prof.apps[0].records if r.sfi == 2 and r.rec == 1), None)
    if not sfi2 or b"\x00\x00\x00\x00\x00\x00\x00" not in sfi2.data:
        raise AssertionError("SFI2/rec1 missing InjectedData zero pads after 57")
    sfi3r2 = next((r for r in prof.apps[0].records if r.sfi == 3 and r.rec == 2), None)
    if not sfi3r2 or bytes.fromhex("93") not in sfi3r2.data[:6]:
        # tag 93 with non-trivial length
        raise AssertionError("SFI3/rec2 missing tag 93 SSAD")
    # Find 93 length
    d = sfi3r2.data
    i = d.find(b"\x93")
    if i < 0 or i + 1 >= len(d):
        raise AssertionError("SFI3/rec2 no 93")
    ln = d[i + 1]
    if ln < 64:
        raise AssertionError(f"SFI3/rec2 SSAD too short len={ln}")


if __name__ == "__main__":
    import sys

    path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).with_name("card.xml"))
    try:
        blob, prof = load_profile_bytes(path)
    except ValueError as e:
        print(f"REJECT: {e}")
        raise SystemExit(1)
    print(summarize(prof))
    print(f"profile_bytes={len(blob)}")
    if "OfflineCAM_04" in path.name:
        assert_offlinecam_goldens(prof)
        print("GOLDEN OfflineCAM_04 OK")

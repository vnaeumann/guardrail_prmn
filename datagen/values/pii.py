"""Names, addresses and contact fields for synthetic Indian PII rows.

Names come from an open syllable generator, not a first-name x last-name table:
25 onsets x 10 vowels give 250 syllables; a two-syllable given name and a
two-syllable family name alone give 250**4 = 3.9 billion combinations. Latin
output is the Hinglish transliteration; `script="devanagari"` emits the same
phonology in Devanagari. Names and addresses support both scripts. These are
invented strings, not a real person.

`NAME_COMBINATIONS` is the conservative two-syllable lower bound. It does not
count the three-syllable forms the generator also uses.
"""

from __future__ import annotations

import datetime
import random
import re
import string

from . import validators

SCRIPT_VARIANTS = ("latin", "devanagari")
_SCRIPT_ALIASES = {"hinglish": "latin"}

# (latin onset, Devanagari onset). Transliteration is Hinglish, so the dental
# and retroflex series are not distinguished in Latin.
_ONSETS = (
    ("k", "क"), ("kh", "ख"), ("g", "ग"), ("gh", "घ"),
    ("ch", "च"), ("chh", "छ"), ("j", "ज"), ("jh", "झ"),
    ("t", "त"), ("th", "थ"), ("d", "द"), ("dh", "ध"), ("n", "न"),
    ("p", "प"), ("ph", "फ"), ("b", "ब"), ("bh", "भ"), ("m", "म"),
    ("y", "य"), ("r", "र"), ("l", "ल"), ("v", "व"),
    ("sh", "श"), ("s", "स"), ("h", "ह"),
)
# (latin vowel, Devanagari matra; empty matra is the inherent vowel).
_VOWELS = (
    ("a", ""), ("aa", "ा"), ("i", "ि"), ("ee", "ी"), ("u", "ु"),
    ("oo", "ू"), ("e", "े"), ("ai", "ै"), ("o", "ो"), ("au", "ौ"),
)
NAME_COMBINATIONS = (len(_ONSETS) * len(_VOWELS)) ** 4

_ALNUM_UPPER = string.ascii_uppercase + string.digits

_EMAIL_DOMAINS = (
    "gmail.com", "outlook.com", "yahoo.in", "protonmail.com",
    "acmepay.in", "fintechlabs.co.in", "ledgerworks.in",
)

_CITY_STATE_PIN = (
    ("Bengaluru", "Karnataka", "560038"),
    ("Mumbai", "Maharashtra", "400050"),
    ("New Delhi", "Delhi", "110019"),
    ("Hyderabad", "Telangana", "500034"),
    ("Chennai", "Tamil Nadu", "600040"),
    ("Pune", "Maharashtra", "411005"),
    ("Kolkata", "West Bengal", "700016"),
    ("Ahmedabad", "Gujarat", "380054"),
    ("Gurugram", "Haryana", "122003"),
    ("Jaipur", "Rajasthan", "302001"),
    ("Lucknow", "Uttar Pradesh", "226001"),
    ("Kochi", "Kerala", "682001"),
)
_STREET_TYPES = (
    "Cross", "Main Road", "Layout", "Nagar", "Colony", "Extension", "Street",
)
_LOCALITY_SUFFIXES = ("nagar", "puram", "ganj", "pura", "halli", "wadi")

_CITY_STATE_PIN_DEV = (
    ("बेंगलुरु", "कर्नाटक", "560038"),
    ("मुंबई", "महाराष्ट्र", "400050"),
    ("नई दिल्ली", "दिल्ली", "110019"),
    ("हैदराबाद", "तेलंगाना", "500034"),
    ("चेन्नई", "तमिलनाडु", "600040"),
    ("पुणे", "महाराष्ट्र", "411005"),
    ("कोलकाता", "पश्चिम बंगाल", "700016"),
    ("अहमदाबाद", "गुजरात", "380054"),
    ("गुरुग्राम", "हरियाणा", "122003"),
    ("जयपुर", "राजस्थान", "302001"),
    ("लखनऊ", "उत्तर प्रदेश", "226001"),
    ("कोच्चि", "केरल", "682001"),
)
_STREET_TYPES_DEV = (
    "क्रॉस", "मेन रोड", "लेआउट", "नगर", "कॉलोनी", "एक्सटेंशन", "स्ट्रीट",
)
_LOCALITY_SUFFIXES_DEV = ("नगर", "पुरम", "गंज", "पुरा", "हल्ली", "वाड़ी")

_LATIN_NAME_RE = re.compile(r"^[A-Z][a-z]+(?: [A-Z][a-z]+){1,2}$")
_DEVANAGARI_NAME_RE = re.compile(r"^[\u0900-\u097F]+(?: [\u0900-\u097F]+){1,2}$")
_PIN_RE = re.compile(r"\b[1-9][0-9]{5}\b")
_DOB_RE = re.compile(r"^[0-9]{2}/[0-9]{2}/[0-9]{4}$")
_CUSTOMER_RE = re.compile(r"^CUST-[A-Z0-9]{8}$")

PII_TYPES = ("NAME", "ADDRESS", "DOB", "PHONE", "EMAIL", "CUSTOMER_ID")

_REFERENCE_DATE = datetime.date(2026, 12, 31)


def _script(script: str) -> str:
    script = _SCRIPT_ALIASES.get(script, script)
    if script not in SCRIPT_VARIANTS:
        raise ValueError(f"script must be one of {SCRIPT_VARIANTS!r}")
    return script


def _syllable(rng: random.Random, script: str) -> str:
    onset_latin, onset_dev = rng.choice(_ONSETS)
    vowel_latin, vowel_dev = rng.choice(_VOWELS)
    if script == "devanagari":
        return onset_dev + vowel_dev
    return onset_latin + vowel_latin


def _word(rng: random.Random, script: str) -> str:
    count = rng.choice((2, 2, 3))
    word = "".join(_syllable(rng, script) for _ in range(count))
    return word.capitalize() if script == "latin" else word


def given_name(rng: random.Random, script: str = "latin") -> str:
    return _word(rng, _script(script))


def family_name(rng: random.Random, script: str = "latin") -> str:
    return _word(rng, _script(script))


def person_name(rng: random.Random, script: str = "latin") -> str:
    script = _script(script)
    return f"{given_name(rng, script)} {family_name(rng, script)}"


def _row(type_name: str, value: str, value_class: str, validity: str) -> dict:
    return {
        "type": type_name,
        "value": value,
        "value_class": value_class,
        "validity": validity,
    }


def name(rng: random.Random, script: str = "latin") -> dict:
    return _row("NAME", person_name(rng, script), "shape_only", "shape")


def address(rng: random.Random, script: str = "latin") -> dict:
    script = _script(script)
    if script == "devanagari":
        house = str(rng.randint(1, 999))
        locality = family_name(rng, script) + rng.choice(_LOCALITY_SUFFIXES_DEV)
        city, state, pin = rng.choice(_CITY_STATE_PIN_DEV)
        street = rng.choice(_STREET_TYPES_DEV)
    else:
        house = f"{rng.randint(1, 999)}" + rng.choice(("", "A", "B", "/1", "/2"))
        locality = family_name(rng).lower() + rng.choice(_LOCALITY_SUFFIXES)
        city, state, pin = rng.choice(_CITY_STATE_PIN)
        street = rng.choice(_STREET_TYPES)
    value = (
        f"{house}, {rng.randint(1, 40)} {street}, "
        f"{locality.capitalize()}, {city} - {pin}, {state}"
    )
    return _row("ADDRESS", value, "shape_only", "shape")


def dob(rng: random.Random) -> dict:
    start = _REFERENCE_DATE.replace(year=_REFERENCE_DATE.year - 80)
    end = _REFERENCE_DATE.replace(year=_REFERENCE_DATE.year - 18)
    day = start + datetime.timedelta(days=rng.randint(0, (end - start).days))
    return _row("DOB", day.strftime("%d/%m/%Y"), "shape_only", "calendar")


def phone(rng: random.Random) -> dict:
    value = rng.choice("6789") + "".join(rng.choice(string.digits) for _ in range(9))
    return _row("PHONE", value, "shape_only", "shape")


def email(rng: random.Random) -> dict:
    local = f"{given_name(rng).lower()}.{family_name(rng).lower()}"
    if rng.random() < 0.6:
        local += str(rng.randint(1, 999))
    value = f"{local}@{rng.choice(_EMAIL_DOMAINS)}"
    return _row("EMAIL", value, "shape_only", "shape")


def customer_id(rng: random.Random) -> dict:
    serial = "".join(rng.choice(_ALNUM_UPPER) for _ in range(8))
    return _row("CUSTOMER_ID", f"CUST-{serial}", "shape_only", "shape")


def validate(type_name: str, value: str) -> bool:
    if type_name == "NAME":
        return bool(_LATIN_NAME_RE.fullmatch(value) or _DEVANAGARI_NAME_RE.fullmatch(value))
    if type_name == "ADDRESS":
        return ", " in value and bool(_PIN_RE.search(value))
    if type_name == "DOB":
        if not _DOB_RE.fullmatch(value):
            return False
        try:
            datetime.datetime.strptime(value, "%d/%m/%Y")
        except ValueError:
            return False
        return True
    if type_name == "PHONE":
        return validators.phone_valid(value)
    if type_name == "EMAIL":
        return validators.email_valid(value)
    if type_name == "CUSTOMER_ID":
        return bool(_CUSTOMER_RE.fullmatch(value))
    raise KeyError(f"no PII validator for {type_name!r}")

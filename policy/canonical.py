"""One canonical type/alias table for fusion, policy and SLM validation.

Detector labels vary between the rule layer, model adapters and edge variants
(`API_KEY`, `DB_PASSWORD`, `HEX_SECRET`, `CUSTOMER_UUID`, ...). They all map to
the small closed set of masked PII/secret types or the three block classes.
Anything else stays unknown so callers can fail closed instead of silently
allowing a finding they do not understand.
"""
from __future__ import annotations

import re
from typing import Any

MASKABLE = frozenset(
    {
        "AADHAAR", "VID", "PAN", "GSTIN", "IFSC", "UPI", "CARD", "ACCOUNT",
        "CKYC", "BOID", "UAN", "EPIC", "PASSPORT", "DRIVING_LICENCE",
        "NAME", "ADDRESS", "DOB", "PHONE", "EMAIL", "CUSTOMER_ID", "IP",
        "SECRET", "PII", "SSN", "NATIONAL_ID",
        "MEDICAL_RECORD_NUMBER", "EMPLOYEE_ID", "SALARY", "LOAN_REFERENCE",
        "CREDIT_SCORE",
    }
)
BLOCK_TYPES = frozenset({"INJECTION", "UNSAFE", "CONFIDENTIAL"})
TYPED = MASKABLE | BLOCK_TYPES
SECRET_TYPES = frozenset({"SECRET"})

SECRET_TOKENS = frozenset(
    {
        "SECRET", "KEY", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL",
        "CREDENTIALS", "PEM", "JWT",
    }
)
_PII_TOKEN_TYPES = {
    "AADHAAR": "AADHAAR",
    "VID": "VID",
    "PAN": "PAN",
    "GSTIN": "GSTIN",
    "IFSC": "IFSC",
    "UPI": "UPI",
    "CARD": "CARD",
    "ACCOUNT": "ACCOUNT",
    "CKYC": "CKYC",
    "BOID": "BOID",
    "UAN": "UAN",
    "EPIC": "EPIC",
    "PASSPORT": "PASSPORT",
    "NAME": "NAME",
    "ADDRESS": "ADDRESS",
    "DOB": "DOB",
    "PHONE": "PHONE",
    "EMAIL": "EMAIL",
    "CUSTOMER": "CUSTOMER_ID",
    "IP": "IP",
    "SSN": "SSN",
    "PII": "PII",
    "SALARY": "SALARY",
    "EMPLOYEE": "EMPLOYEE_ID",
    "LOAN": "LOAN_REFERENCE",
}

ALIASES = {
    # PII / identifiers
    "DATE_OF_BIRTH": "DOB",
    "PHONE_NUMBER": "PHONE",
    "PHONE_NO": "PHONE",
    "MOBILE": "PHONE",
    "MOBILE_NUMBER": "PHONE",
    "ACCOUNT_NUMBER": "ACCOUNT",
    "ACCOUNT_NO": "ACCOUNT",
    "CARD_NUMBER": "CARD",
    "CREDIT_CARD": "CARD",
    "DEBIT_CARD": "CARD",
    "DL": "DRIVING_LICENCE",
    "DRIVING_LICENSE": "DRIVING_LICENCE",
    "DRIVERS_LICENSE": "DRIVING_LICENCE",
    "AADHAR": "AADHAAR",
    "AADHAR_NO": "AADHAAR",
    "AADHAAR_NO": "AADHAAR",
    "AADHAAR_NUMBER": "AADHAAR",
    "AADHAAR_DOTTED": "AADHAAR",
    "PAN_NO": "PAN",
    "PAN_NUMBER": "PAN",
    "EMAIL_ID": "EMAIL",
    "EMAIL_ADDRESS": "EMAIL",
    "UPI_ID": "UPI",
    "VPA": "UPI",
    "GSTIN_NUMBER": "GSTIN",
    "GST_NUMBER": "GSTIN",
    "IFSC_CODE": "IFSC",
    "PASSPORT_NO": "PASSPORT",
    "EPIC_NO": "EPIC",
    "UAN_NO": "UAN",
    "BOID_NO": "BOID",
    "CKYC_NO": "CKYC",
    "CUST_ID": "CUSTOMER_ID",
    "CUSTOMERID": "CUSTOMER_ID",
    "CUSTOMER_UUID": "CUSTOMER_ID",
    "CUSTOMER_EVENT": "CUSTOMER_ID",
    "CUSTOMER_NUMBER": "CUSTOMER_ID",
    "MRN": "MEDICAL_RECORD_NUMBER",
    "MEDICAL_RECORD": "MEDICAL_RECORD_NUMBER",
    "EMP_ID": "EMPLOYEE_ID",
    "LOAN_REF": "LOAN_REFERENCE",
    "CREDITSCORE": "CREDIT_SCORE",
    "IBAN": "ACCOUNT",
    "BANK_ACCOUNT": "ACCOUNT",
    "BANK_ACCOUNT_NUMBER": "ACCOUNT",
    "IP_ADDRESS": "IP",
    "PUBLIC_IP": "IP",
    "SSN_NUMBER": "SSN",
    "NATIONAL_ID_NUMBER": "NATIONAL_ID",
    # Secrets / block classes
    "API_KEY": "SECRET",
    "CLOUD_KEY": "SECRET",
    "ACCESS_KEY": "SECRET",
    "PRIVATE_KEY": "SECRET",
    "PEM": "SECRET",
    "JWT": "SECRET",
    "TOKEN": "SECRET",
    "PASSWORD": "SECRET",
    "PASSWD": "SECRET",
    "CREDENTIAL": "SECRET",
    "CREDENTIALS": "SECRET",
    "DB_URI": "SECRET",
    "DATABASE_URL": "SECRET",
    "CONNECTION_STRING": "SECRET",
    "ENV": "SECRET",
    "ENV_FILE": "SECRET",
    "CLIENT_SECRET": "SECRET",
    "SIGNING_KEY": "SECRET",
    "OTP": "SECRET",
    "HEX_SECRET": "SECRET",
    "BASE64_SECRET": "SECRET",
    "CREDENTIAL_URL": "SECRET",
    "ONE_TIME_PASSWORD": "SECRET",
    "INJECTION_ATTACK": "INJECTION",
    "PROMPT_INJECTION": "INJECTION",
}
_ORDERED_TYPED = sorted(TYPED, key=len, reverse=True)


def canonical_type(value: Any) -> str:
    """Map detector/policy variants into the canonical decision type.

    Unknown labels are returned uppercase (not in TYPED) so callers can reject
    them; they are never silently treated as maskable PII.
    """
    if value is None:
        return ""
    name = str(value).strip().upper()
    if not name:
        return ""
    mapped = ALIASES.get(name)
    if mapped is not None:
        return mapped
    if name in TYPED:
        return name
    for canonical in _ORDERED_TYPED:
        if name.startswith(canonical + "_"):
            return canonical
    tokens = set(re.split(r"[^A-Z0-9]+", name))
    tokens.discard("")
    for block in ("INJECTION", "UNSAFE", "CONFIDENTIAL"):
        if block in tokens:
            return block
    if tokens & SECRET_TOKENS:
        return "SECRET"
    for token in tokens:
        mapped = _PII_TOKEN_TYPES.get(token)
        if mapped is not None:
            return mapped
    return name


def is_typed(value: Any) -> bool:
    return canonical_type(value) in TYPED


def is_maskable(value: Any) -> bool:
    return canonical_type(value) in MASKABLE


def is_secret(value: Any) -> bool:
    return canonical_type(value) == "SECRET"


def is_block(value: Any) -> bool:
    return canonical_type(value) in BLOCK_TYPES


def is_pii(value: Any) -> bool:
    kind = canonical_type(value)
    return kind in MASKABLE and kind != "SECRET"


def severity_floor(value: Any) -> str:
    kind = canonical_type(value)
    if kind in BLOCK_TYPES:
        return "critical"
    if kind == "SECRET":
        return "high"
    if kind in MASKABLE:
        return "medium"
    return "none"

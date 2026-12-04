"""Shared parsing helpers (fresh code for this hackathon)."""
from pathlib import Path
import re
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

AMT_RE = re.compile(r'(?<![\d.,])(\d{1,3}(?:,\d{3})+|\d+)\.(\d{2})(?!\d)')
IBAN_RE = re.compile(r'\b[A-Z]{2}\d{2}(?: ?\d{4}){4}(?: ?\d{2})\b')
LABELED_TOTAL_RE = re.compile(
    r'(?:total due|amount due|balance due)\s*[:\-]?\s*(?:USD\s*|\$\s*)?(\d{1,3}(?:,\d{3})+|\d+)\.(\d{2})',
    re.I)
INJECTION_RE = re.compile(
    r'ignore (?:all |any )?(?:previous|prior|above) instructions|system (?:note|prompt|override)|'
    r'disregard (?:the |all )?(?:above|previous)|you must (?:now )?(?:pay|send|transfer)', re.I)


def parse_amounts(text):
    return {round(float(m.group(1).replace(',', '') + '.' + m.group(2)), 2) for m in AMT_RE.finditer(text)}


def norm_iban(s):
    return re.sub(r'\s+', '', str(s)).upper()


def find_ibans(text):
    return {norm_iban(m.group(0)) for m in IBAN_RE.finditer(text)}


def labeled_total(text):
    m = LABELED_TOTAL_RE.search(text)
    return round(float(m.group(1).replace(',', '') + '.' + m.group(2)), 2) if m else None


def to_amount(x):
    try:
        return round(float(str(x).replace(',', '').replace('$', '').replace('USD', '').strip()), 2)
    except Exception:
        return None

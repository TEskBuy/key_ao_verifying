import re
import unicodedata
from dataclasses import dataclass, asdict
from difflib import SequenceMatcher

BI_PATTERN = re.compile(r"^\d{9}[A-Z]{2}\d{3}$")  # formato do BI angolano: 9 digitos + 2 letras + 3 digitos


def normalize_name(s: str | None) -> str:
    s = unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode().upper()
    return " ".join(re.sub(r"[^A-Z ]", " ", s).split())


def normalize_bi(s: str | None) -> str:
    return re.sub(r"\s+", "", (s or "")).upper()


def name_similarity(a: str | None, b: str | None) -> float:
    a, b = normalize_name(a), normalize_name(b)
    if not a or not b:
        return 0.0
    plain = SequenceMatcher(None, a, b).ratio()
    sorted_ = SequenceMatcher(None, " ".join(sorted(a.split())), " ".join(sorted(b.split()))).ratio()
    return max(plain, sorted_)


@dataclass
class MatchResult:
    number_match: bool
    name_score: float
    dob_match: bool
    filiation_score: float | None
    relevant_mismatch: bool

    def summary(self) -> dict:
        d = asdict(self)
        d["name_score"] = round(self.name_score, 3)
        if self.filiation_score is not None:
            d["filiation_score"] = round(self.filiation_score, 3)
        return d


def compare(ocr: dict, record: dict) -> MatchResult:
    number_match = bool(normalize_bi(ocr.get("bi_number")))  # a consulta e feita por este numero
    name_score = name_similarity(ocr.get("full_name"), record.get("name"))
    dob_match = bool(ocr.get("birth_date")) and ocr.get("birth_date") == record.get("birth_date")

    fil = []
    for o, r in (("father_name", "father_name"), ("mother_name", "mother_name")):
        if ocr.get(o) and record.get(r):  # filiacao so quando disponibilizada pelas duas partes
            fil.append(name_similarity(ocr[o], record[r]))
    filiation = sum(fil) / len(fil) if fil else None

    mismatch = name_score < 0.85 or not dob_match or (filiation is not None and filiation < 0.70)
    return MatchResult(number_match, name_score, dob_match, filiation, mismatch)

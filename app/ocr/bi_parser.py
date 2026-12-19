"""Extrai os campos do Bilhete de Identidade a partir de linhas de texto.

ATENCAO: o formato do numero do BI (9 digitos + 2 letras + 3 digitos) e os rotulos abaixo sao
suposicoes de trabalho e NAO foram validados contra documentos reais (antigo e novo). Calibrar com
amostras reais antes de usar em producao: ajustar LABELS e acrescentar variantes.
Resultados do OCR nunca sao prova de autenticidade; servem apenas de entrada para a consulta oficial."""
import re
from datetime import date

from ..matching import BI_PATTERN, normalize_name
from .engine import OcrLine

LABELS = {
    "full_name": ["NOME COMPLETO", "NOME"],
    "birth_date": ["DATA DE NASCIMENTO", "NASCIDO EM", "NASCIMENTO"],
    "birthplace": ["NATURALIDADE", "NATURAL DE"],
    "father_name": ["NOME DO PAI", "PAI"],
    "mother_name": ["NOME DA MAE", "MAE"],
    "issue_date": ["DATA DE EMISSAO", "EMITIDO EM", "EMISSAO"],
    "expiry_date": ["DATA DE VALIDADE", "VALIDO ATE", "VALIDADE"],
}
REQUIRED = ("full_name", "bi_number", "birth_date")
MONTHS = {m: i + 1 for i, m in enumerate(
    ["JANEIRO", "FEVEREIRO", "MARCO", "ABRIL", "MAIO", "JUNHO", "JULHO", "AGOSTO", "SETEMBRO", "OUTUBRO", "NOVEMBRO", "DEZEMBRO"])}

_NUM = re.compile(r"\b([0-9OQIL]{9})\s?([A-Z0-9]{2})\s?([0-9OQIL]{3})\b")
_DATE_NUM = re.compile(r"\b(\d{1,2})\s*[/.\-\s]\s*(\d{1,2})\s*[/.\-\s]\s*(\d{4})\b")
_DATE_TXT = re.compile(r"\b(\d{1,2})\s+(?:DE\s+)?([A-Z]+)\s+(?:DE\s+)?(\d{4})\b")
_TO_DIGIT = str.maketrans({"O": "0", "Q": "0", "I": "1", "L": "1"})
_TO_LETTER = str.maketrans({"0": "O", "1": "I", "5": "S", "8": "B"})


def _norm(s: str) -> str:
    import unicodedata
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().upper().strip()


def parse_bi_number(text: str) -> str | None:
    for m in _NUM.finditer(text):
        cand = m.group(1).translate(_TO_DIGIT) + m.group(2).translate(_TO_LETTER) + m.group(3).translate(_TO_DIGIT)
        if BI_PATTERN.match(cand):
            return cand
    return None


def parse_date(text: str) -> str | None:
    t = _norm(text)
    cands = []
    if (m := _DATE_NUM.search(t)):
        cands.append((int(m.group(3)), int(m.group(2)), int(m.group(1))))
    if (m := _DATE_TXT.search(t)) and m.group(2) in MONTHS:
        cands.append((int(m.group(3)), MONTHS[m.group(2)], int(m.group(1))))
    for y, mo, d in cands:
        try:
            return date(y, mo, d).isoformat()
        except ValueError:
            continue
    return None


def _clean_name(s: str) -> str | None:
    s = normalize_name(s)
    return s if len(s) >= 3 else None


def _match_label(line: str):
    """Devolve (campo, resto_da_linha) se a linha comeca por um rotulo conhecido."""
    t = _norm(line)
    for field, aliases in LABELS.items():
        for a in sorted(aliases, key=len, reverse=True):
            if t == a or re.match(rf"^{re.escape(a)}\b\s*[:\-]?\s*(.*)$", t):
                rest = re.sub(rf"^{re.escape(a)}\b\s*[:\-]?\s*", "", t)
                return field, rest
    return None


def parse_lines(lines: list[OcrLine]) -> tuple[dict, dict]:
    """Devolve (campos, confianca_por_campo). Campos nao encontrados ficam a None."""
    fields: dict = {k: None for k in [*LABELS, "bi_number"]}
    conf: dict = {k: 0.0 for k in fields}

    full = "\n".join(l.text for l in lines)
    if (num := parse_bi_number(_norm(full))):
        fields["bi_number"] = num
        conf["bi_number"] = max((l.conf for l in lines if parse_bi_number(_norm(l.text)) == num), default=0.0)

    for idx, line in enumerate(lines):
        # "FILHO DE <pai> E DE <mae>"
        t = _norm(line.text)
        if (m := re.match(r"^FILH[OA] DE\s+(.+?)\s+E DE\s+(.+)$", t)):
            for key, val in (("father_name", m.group(1)), ("mother_name", m.group(2))):
                if fields[key] is None and (n := _clean_name(val)):
                    fields[key], conf[key] = n, line.conf
            continue
        hit = _match_label(line.text)
        if not hit:
            continue
        field, rest = hit
        if fields[field] is not None:
            continue
        used = [line.conf]
        if not rest and idx + 1 < len(lines):  # valor na linha seguinte
            rest, used = _norm(lines[idx + 1].text), [line.conf, lines[idx + 1].conf]
        if not rest:
            continue
        value = parse_date(rest) if field.endswith("_date") else _clean_name(rest)
        if value:
            fields[field], conf[field] = value, min(used)
    return fields, conf


def overall_confidence(fields: dict, conf: dict) -> float:
    """Minimo da confianca dos campos obrigatorios; 0 se algum faltar."""
    if any(fields.get(k) is None for k in REQUIRED):
        return 0.0
    return round(min(conf[k] for k in REQUIRED), 3)

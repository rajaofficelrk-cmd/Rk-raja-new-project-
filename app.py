import json
import re
import unicodedata
from typing import Any


def normalize_text(text: str) -> str:
    """Unicode normalize karke extra spaces aur control chars clean karta hai."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = re.sub(r"[\u200b-\u200f\u202a-\u202e]", "", normalized)
    normalized = re.sub(r"[ \t]+", " ", normalized)
    return normalized.strip()


def detect_scripts(text: str) -> dict[str, int]:
    """Different scripts ke character counts nikalta hai."""
    return {
        "latin": len(re.findall(r"[A-Za-z]", text)),
        "cjk": len(re.findall(r"[\u4e00-\u9fff]", text)),
        "greek": len(re.findall(r"[\u0370-\u03ff]", text)),
        "cyrillic": len(re.findall(r"[\u0400-\u04ff]", text)),
        "emoji": len(re.findall(r"[\U0001f300-\U0001faff]", text)),
    }


def extract_amounts(text: str) -> list[str]:
    """Numbers/amounts aur currency hints extract karta hai."""
    pattern = re.compile(
        r"(?:\b\d{1,3}(?:[.,]\d{3})+\b|\b\d+\b)\s*(?:taka|bdt|php|gcash|maya)?",
        re.IGNORECASE,
    )
    return [m.group(0).strip() for m in pattern.finditer(text)]


def analyze_message(raw_text: str) -> dict[str, Any]:
    cleaned = normalize_text(raw_text)
    script_counts = detect_scripts(cleaned)
    active_scripts = [k for k, v in script_counts.items() if v > 0 and k != "emoji"]

    rules = {
        "payment_rails": r"\b(gcash|maya|taka|bdt|php|upi|crypto|usdt)\b",
        "contradictory_terms": r"(no\s*advance|pay\s*first|deposit|booking|prepayment)",
        "promo_keywords": r"(vcs|video\s*call|selfcumshow|gf\s*experience|promo|sample)",
        "trailing_code_marker": r"\bcode\s*$",
    }

    matched_rules: dict[str, list[str]] = {}
    score = 0

    for name, pattern in rules.items():
        hits = re.findall(pattern, cleaned, flags=re.IGNORECASE | re.MULTILINE)
        if hits:
            matched_rules[name] = sorted({h.lower() if isinstance(h, str) else str(h) for h in hits})
            score += 25 if name != "trailing_code_marker" else 5

    mixed_script_evasion = len(active_scripts) >= 3
    if mixed_script_evasion:
        score += 30

    score = min(score, 100)

    if score >= 60:
        verdict = "high_risk_spam_or_scam_template"
    elif score >= 30:
        verdict = "suspicious"
    else:
        verdict = "low_risk"

    return {
        "verdict": verdict,
        "risk_score": score,
        "mixed_script_evasion": mixed_script_evasion,
        "active_scripts": active_scripts,
        "script_counts": script_counts,
        "matched_rules": matched_rules,
        "extracted_amounts_sample": extract_amounts(cleaned)[:15],
        "line_count": len(cleaned.splitlines()),
        "char_count": len(cleaned),
    }


def main() -> None:
    sample_text = """
    Görüntülü Seks Hizmeti
    10 达基卡 400 塔卡
    20 达基卡 670 塔卡。
    - 奥德梅·亚普马丹·翁斯
    💸 ΤΙΜΕΣ ΥΠΗΡΕΣΙΩΝ
    💳 ΤΡΟΠΟΙ ΠΛΗΡΩΜΗΣ: GCASH & MAYA
    🚫 ΟΧΙ ΠΡΟΚΑΤΑΒΟΛΗ!
    📩 ΣΤΕΙΛΤΕ ΜΗΝΥΜΑ ΓΙΑ ΚΡΑΤΗΣΗ & ΔΙΑΘΕΣΙΜΟΤΗΤΑ 📩 code
    """

    report = analyze_message(sample_text)
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

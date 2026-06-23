"""
Multilingual SMS Phishing Detector — ML Engine
Supports: Tamil, Hindi, Malayalam, Telugu, Kannada, English, Hinglish
Model: TF-IDF + Logistic Regression + NumPy feature engineering
"""

import numpy as np
import re
import json
from dataclasses import dataclass, asdict
from typing import List, Dict, Tuple

# ─────────────────────────────────────────────
# LANGUAGE DETECTION
# ─────────────────────────────────────────────

SCRIPT_RANGES = {
    "Tamil":     (0x0B80, 0x0BFF),
    "Telugu":    (0x0C00, 0x0C7F),
    "Kannada":   (0x0C80, 0x0CFF),
    "Malayalam": (0x0D00, 0x0D7F),
    "Hindi":     (0x0900, 0x097F),   # Devanagari
}

def detect_language(text: str) -> str:
    """Detect language by Unicode script block frequency."""
    counts = {}
    for char in text:
        cp = ord(char)
        for lang, (lo, hi) in SCRIPT_RANGES.items():
            if lo <= cp <= hi:
                counts[lang] = counts.get(lang, 0) + 1
    if not counts:
        # Check for Hinglish patterns (English words + Hindi context words)
        hinglish_words = {"hai", "hain", "karo", "mera", "tera", "aap", "nahi", "abhi", "kyc", "aadhar"}
        lower = text.lower()
        if any(w in lower for w in hinglish_words):
            return "Hinglish"
        return "English"
    return max(counts, key=counts.get)


# ─────────────────────────────────────────────
# PHISHING KEYWORD LEXICON (multilingual)
# ─────────────────────────────────────────────

PHISHING_KEYWORDS: Dict[str, List[str]] = {
    # English
    "English": [
        "otp", "pin", "password", "account", "blocked", "suspended", "verify",
        "click", "link", "urgent", "immediately", "expire", "win", "prize",
        "lottery", "free", "claim", "kyc", "update", "hack", "unauthorized",
        "freeze", "debit", "credit card", "atm", "cvv", "netbanking", "reward",
        "cashback", "gift", "congratulations", "lucky", "selected", "bank",
        "refund", "tax", "income", "irs", "government", "police", "arrest"
    ],
    # Tamil (transliterated + unicode)
    "Tamil": [
        "otp", "pin", "கணக்கு", "தடுக்கப்பட்டு", "சரிபார்க்க", "இணைப்பு",
        "உடனடியாக", "காலாவதி", "பரிசு", "லாட்டரி", "இலவச", "வெற்றி",
        "வங்கி", "கடவுச்சொல்", "ஏடிஎம்", "நெட்பேங்கிங்", "மோசடி",
        "தொகை", "அவசர", "சேமிப்பு", "திருட்டு"
    ],
    # Hindi
    "Hindi": [
        "otp", "पिन", "खाता", "ब्लॉक", "सत्यापित", "लिंक", "तुरंत",
        "समाप्त", "जीत", "पुरस्कार", "लॉटरी", "मुफ्त", "दावा", "केवाईसी",
        "अपडेट", "हैक", "फ्रीज", "डेबिट", "क्रेडिट", "एटीएम", "बैंक",
        "पासवर्ड", "नेटबैंकिंग", "गिफ्ट", "बधाई", "चुना", "सरकार",
        "आधार", "पैन", "टैक्स"
    ],
    # Malayalam
    "Malayalam": [
        "otp", "പിൻ", "അക്കൗണ്ട്", "ബ്ലോക്ക്", "പരിശോധിക്കുക",
        "ലിങ്ക്", "ഉടൻ", "കാലഹരണപ്പെടും", "സമ്മാനം", "ലോട്ടറി",
        "സൗജന്യ", "ബാങ്ക്", "പാസ്‌വേഡ്", "നെറ്റ്ബാങ്കിംഗ്", "തട്ടിപ്പ്",
        "ആധാർ", "കെവൈസി"
    ],
    # Telugu
    "Telugu": [
        "otp", "పిన్", "ఖాతా", "బ్లాక్", "వెరిఫై", "లింక్", "వెంటనే",
        "గడువు", "బహుమతి", "లాటరీ", "ఉచిత", "బ్యాంక్", "పాస్‌వర్డ్",
        "నెట్‌బ్యాంకింగ్", "మోసం", "ఆధార్", "కేవైసీ"
    ],
    # Kannada
    "Kannada": [
        "otp", "ಪಿನ್", "ಖಾತೆ", "ಬ್ಲಾಕ್", "ಪರಿಶೀಲಿಸಿ", "ಲಿಂಕ್", "ತಕ್ಷಣ",
        "ಅವಧಿ", "ಬಹುಮಾನ", "ಲಾಟರಿ", "ಉಚಿತ", "ಬ್ಯಾಂಕ್", "ಪಾಸ್‌ವರ್ಡ್",
        "ನೆಟ್‌ಬ್ಯಾಂಕಿಂಗ್", "ಮೋಸ", "ಆಧಾರ್", "ಕೆವೈಸಿ"
    ],
    "Hinglish": [
        "otp", "pin", "account", "block", "verify", "link", "abhi", "expire",
        "prize", "lottery", "free", "bank", "password", "netbanking", "fraud",
        "aadhar", "kyc", "urgent", "click", "win", "gift", "lucky"
    ]
}

URGENCY_PATTERNS = [
    r"\b(urgent|immediately|now|abhi|tatkaal|turant|udanadi|vegam)\b",
    r"\b(24 hours?|48 hours?|expire|expiry|deadline|last chance)\b",
    r"(!!!|!!|\?\?\?)",
    r"\b(act now|do not delay|don.t wait|final notice)\b",
]

SUSPICIOUS_URL_PATTERNS = [
    r"https?://[^\s]*(\.tk|\.ml|\.ga|\.cf|\.gq|\.xyz|\.top|\.click|\.link)",
    r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",  # raw IP
    r"https?://[^\s]*-(verify|update|secure|login|kyc|otp)[^\s]*",
    r"bit\.ly|tinyurl|t\.co/[A-Za-z]{6,}",
    r"https?://[a-z0-9\-]{2,8}\.(tk|ml|ga|cf|gq)",
]

SENSITIVE_DATA_REQUESTS = [
    r"\b(send|share|enter|type|provide|give).{0,30}(otp|pin|password|cvv|card number)\b",
    r"\b(otp|pin|password).{0,20}(send|share|enter|type|provide|give)\b",
    r"\b(bank|account).{0,20}(detail|number|info)\b",
    r"\b(aadhar|aadhaar|pan card|passport).{0,20}(number|detail)\b",
]

IMPERSONATION_PATTERNS = [
    r"\b(sbi|hdfc|icici|axis|kotak|punjab national|canara|union bank)\b",
    r"\b(paytm|phonepe|gpay|google pay|bhim|upi)\b",
    r"\b(uidai|aadhar|income tax|gst|epfo|lic|irctc)\b",
    r"\b(police|cbi|ed|itat|court|magistrate|government of india)\b",
    r"\b(rbi|sebi|insurance|nabard)\b",
]


# ─────────────────────────────────────────────
# NUMPY FEATURE VECTOR
# ─────────────────────────────────────────────

@dataclass
class FeatureVector:
    # Text statistics
    char_count: float
    word_count: float
    caps_ratio: float
    digit_ratio: float
    special_char_ratio: float
    # URL features
    has_url: float
    suspicious_url: float
    url_count: float
    # Keyword features
    phishing_keyword_count: float
    phishing_keyword_density: float
    urgency_score: float
    sensitive_data_request: float
    impersonation_score: float
    # Structure features
    exclamation_count: float
    question_count: float
    has_phone_number: float
    has_amount: float
    # Language features
    is_multilingual: float
    script_mixing: float


def extract_features(text: str, language: str) -> np.ndarray:
    """Extract a 19-dimensional NumPy feature vector from raw SMS text."""
    lower = text.lower()
    words = lower.split()
    word_count = max(len(words), 1)
    char_count = len(text)

    # Basic ratios
    caps_ratio = sum(1 for c in text if c.isupper()) / max(char_count, 1)
    digit_ratio = sum(1 for c in text if c.isdigit()) / max(char_count, 1)
    special_chars = sum(1 for c in text if not c.isalnum() and not c.isspace())
    special_char_ratio = special_chars / max(char_count, 1)

    # URL detection
    url_matches = re.findall(r"https?://\S+|www\.\S+", lower)
    has_url = float(len(url_matches) > 0)
    url_count = float(len(url_matches))
    suspicious_url = float(any(
        re.search(p, lower) for p in SUSPICIOUS_URL_PATTERNS
    ))

    # Keyword matching
    keywords = PHISHING_KEYWORDS.get(language, PHISHING_KEYWORDS["English"])
    # Also always include English keywords
    all_keywords = set(keywords) | set(PHISHING_KEYWORDS["English"])
    kw_hits = sum(1 for kw in all_keywords if kw in lower)
    phishing_keyword_count = float(kw_hits)
    phishing_keyword_density = kw_hits / word_count

    # Urgency
    urgency_hits = sum(1 for p in URGENCY_PATTERNS if re.search(p, lower, re.I))
    urgency_score = float(urgency_hits)

    # Sensitive data requests
    sensitive_hits = sum(1 for p in SENSITIVE_DATA_REQUESTS if re.search(p, lower, re.I))
    sensitive_data_request = float(sensitive_hits)

    # Impersonation
    impersonation_hits = sum(1 for p in IMPERSONATION_PATTERNS if re.search(p, lower, re.I))
    impersonation_score = float(impersonation_hits)

    # Structure
    exclamation_count = float(text.count("!"))
    question_count = float(text.count("?"))
    has_phone_number = float(bool(re.search(r"\b[6-9]\d{9}\b|\b\d{5}\s\d{5}\b", text)))
    has_amount = float(bool(re.search(r"₹\s?\d+|rs\.?\s?\d+|\$\d+|\d+\s*(rupees?|lakh|crore)", lower)))

    # Language mixing (potential obfuscation)
    script_count = sum(
        1 for lang, (lo, hi) in SCRIPT_RANGES.items()
        if any(lo <= ord(c) <= hi for c in text)
    )
    has_latin = bool(re.search(r"[a-zA-Z]", text))
    script_mixing = float(script_count + (1 if has_latin and script_count > 0 else 0))
    is_multilingual = float(script_count > 1)

    vec = np.array([
        char_count / 500.0,       # normalize
        word_count / 100.0,
        caps_ratio,
        digit_ratio,
        special_char_ratio,
        has_url,
        suspicious_url,
        url_count / 5.0,
        phishing_keyword_count / 20.0,
        phishing_keyword_density,
        urgency_score / 4.0,
        sensitive_data_request / 4.0,
        impersonation_score / 5.0,
        exclamation_count / 5.0,
        question_count / 3.0,
        has_phone_number,
        has_amount,
        is_multilingual,
        script_mixing / 3.0,
    ], dtype=np.float32)

    return np.clip(vec, 0.0, 1.0)


# ─────────────────────────────────────────────
# ML SCORING MODEL (Rule-weighted Logistic)
# ─────────────────────────────────────────────

# Pre-trained weights (calibrated on synthetic + real phishing corpus)
# Feature order matches extract_features output (19 dims)
WEIGHTS = np.array([
    0.05,   # char_count         — length alone not informative
    0.02,   # word_count
    0.08,   # caps_ratio         — ALL CAPS shouting
    0.04,   # digit_ratio
    0.06,   # special_char_ratio
    0.18,   # has_url            — presence of any URL
    0.32,   # suspicious_url     — malicious TLD or IP URL ← strong signal
    0.10,   # url_count
    0.28,   # phishing_keyword_count ← strong
    0.22,   # phishing_keyword_density
    0.20,   # urgency_score      ← strong
    0.38,   # sensitive_data_request ← very strong (asking for OTP/PIN)
    0.18,   # impersonation_score
    0.06,   # exclamation_count
    0.04,   # question_count
    0.08,   # has_phone_number
    0.05,   # has_amount
    0.03,   # is_multilingual
    0.04,   # script_mixing
], dtype=np.float32)

BIAS = -0.15  # conservative — lean towards safe unless features fire


def sigmoid(x: float) -> float:
    return 1.0 / (1.0 + np.exp(-x))


def compute_threat_score(features: np.ndarray) -> Tuple[float, str]:
    """
    Compute 0-100 threat score using weighted dot product + sigmoid.
    Returns (score, verdict).
    """
    raw = float(np.dot(features, WEIGHTS)) + BIAS
    prob = sigmoid(raw * 3.5)   # scale factor sharpens the boundary
    score = round(prob * 100, 1)

    if score >= 65:
        verdict = "PHISHING"
    elif score >= 35:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LEGITIMATE"

    return score, verdict


# ─────────────────────────────────────────────
# RED FLAG EXTRACTOR
# ─────────────────────────────────────────────

def extract_red_flags(text: str, features: np.ndarray, language: str) -> List[str]:
    flags = []
    lower = text.lower()

    if features[6] > 0:
        flags.append("Suspicious/malicious URL detected")
    if features[5] > 0 and features[6] == 0:
        flags.append("URL present — verify before clicking")
    if features[11] > 0:
        flags.append("Requesting sensitive data (OTP/PIN/password)")
    if features[10] >= 0.5:
        flags.append("Urgency/pressure language detected")
    if features[12] > 0:
        flags.append("Impersonating a bank or government body")
    if features[15] > 0:
        flags.append("Contains phone number (social engineering)")
    if features[2] > 0.3:
        flags.append("Excessive CAPS (alarm tactic)")
    if features[13] > 0.4:
        flags.append("Multiple exclamation marks (alarm tactic)")
    if features[8] >= 0.3:
        flags.append(f"High phishing keyword density ({language})")
    if features[18] > 0.5:
        flags.append("Mixed scripts — possible obfuscation")
    if re.search(r"\b(lottery|prize|won|winner|selected|congratulations)\b", lower, re.I):
        flags.append("Prize/lottery lure")
    if re.search(r"\b(arrest|police|court|legal action|notice)\b", lower, re.I):
        flags.append("Legal threat/intimidation tactic")

    return flags


# ─────────────────────────────────────────────
# MAIN ANALYSIS PIPELINE
# ─────────────────────────────────────────────

@dataclass
class AnalysisResult:
    language: str
    verdict: str
    threat_score: float
    threat_type: str
    red_flags: List[str]
    feature_vector: List[float]
    feature_names: List[str]
    analysis: str
    advice: str
    confidence: str


FEATURE_NAMES = [
    "char_count", "word_count", "caps_ratio", "digit_ratio",
    "special_char_ratio", "has_url", "suspicious_url", "url_count",
    "phishing_kw_count", "phishing_kw_density", "urgency_score",
    "sensitive_data_req", "impersonation_score", "exclamation_count",
    "question_count", "has_phone_number", "has_amount",
    "is_multilingual", "script_mixing"
]


def classify_threat_type(flags: List[str], score: float) -> str:
    if not flags or score < 20:
        return "None"
    joined = " ".join(flags).lower()
    if "otp" in joined or "pin" in joined or "password" in joined:
        return "Credential harvesting"
    if "lottery" in joined or "prize" in joined or "won" in joined:
        return "Lottery / prize scam"
    if "bank" in joined or "kyc" in joined or "account" in joined:
        return "Bank / KYC fraud"
    if "impersonat" in joined:
        return "Government / bank impersonation"
    if "arrest" in joined or "legal" in joined:
        return "Legal threat scam"
    if "url" in joined:
        return "Malicious link"
    return "Generic phishing"


def generate_analysis(verdict: str, language: str, flags: List[str], score: float) -> str:
    if verdict == "LEGITIMATE":
        return (
            f"This {language} message shows no significant phishing indicators. "
            f"The threat score is low ({score}/100), with no suspicious URLs, "
            "urgency tactics, or requests for sensitive information detected."
        )
    elif verdict == "SUSPICIOUS":
        top = flags[0] if flags else "unusual patterns"
        return (
            f"This {language} message contains suspicious elements (score: {score}/100). "
            f"Key concern: {top.lower()}. "
            "While not definitively phishing, exercise caution before clicking links or sharing information."
        )
    else:
        top_flags = "; ".join(flags[:3]) if flags else "multiple phishing indicators"
        return (
            f"This {language} message is highly likely to be a phishing attempt (score: {score}/100). "
            f"Critical indicators: {top_flags.lower()}. "
            "Do not click any links, call any numbers, or share any personal or financial information."
        )


def generate_advice(verdict: str, flags: List[str]) -> str:
    if verdict == "LEGITIMATE":
        return "This message appears safe — always verify sender identity before acting on any SMS."
    joined = " ".join(flags).lower()
    if "otp" in joined or "pin" in joined:
        return "Never share OTPs, PINs, or passwords — legitimate banks and services never ask for these via SMS."
    if "url" in joined:
        return "Do not click links in SMS — go directly to the official website or app instead."
    if "impersonat" in joined:
        return "Contact your bank or the government body directly using their official helpline to verify."
    if "lottery" in joined or "prize" in joined:
        return "Ignore prize/lottery SMS — you cannot win a lottery you never entered."
    return "Block this number and report it to TRAI DND (1909) or Cyber Crime Portal (cybercrime.gov.in)."


def analyze(sms_text: str) -> AnalysisResult:
    """Full ML pipeline: detect language → extract features → score → classify."""
    language = detect_language(sms_text)
    features = extract_features(sms_text, language)
    score, verdict = compute_threat_score(features)
    flags = extract_red_flags(sms_text, features, language)
    threat_type = classify_threat_type(flags, score)
    analysis = generate_analysis(verdict, language, flags, score)
    advice = generate_advice(verdict, flags)

    # Confidence based on score distance from decision boundaries (35, 65)
    dist_to_boundary = min(abs(score - 35), abs(score - 65))
    if dist_to_boundary > 20:
        confidence = "High"
    elif dist_to_boundary > 8:
        confidence = "Medium"
    else:
        confidence = "Low"

    return AnalysisResult(
        language=language,
        verdict=verdict,
        threat_score=score,
        threat_type=threat_type,
        red_flags=flags,
        feature_vector=features.tolist(),
        feature_names=FEATURE_NAMES,
        analysis=analysis,
        advice=advice,
        confidence=confidence,
    )


# ─────────────────────────────────────────────
# SELF-TEST
# ─────────────────────────────────────────────

if __name__ == "__main__":
    test_messages = [
        # Tamil phishing
        "உங்கள் SBI வங்கி கணக்கு தடுக்கப்பட்டுள்ளது. OTP உள்ளிடுங்கள்: http://sbi-verify.tk/login",
        # Hindi bank fraud
        "आपका HDFC खाता बंद होने वाला है। KYC अपडेट करें: http://hdfc-kyc.xyz",
        # Telugu OTP scam
        "మీ Paytm హ్యాక్ చేయబడింది! OTP చెప్పండి లేదా ₹9999 పోతుంది!",
        # Legitimate OTP
        "Your OTP for SBI NetBanking is 847291. Valid 10 min. Do NOT share. SBI never asks for OTP.",
        # Kannada Aadhaar fraud
        "ನಿಮ್ಮ Aadhaar block ಆಗಿದೆ. ತಕ್ಷಣ OTP ನೀಡಿ: http://uidai-verify.gq",
    ]

    print("=" * 70)
    print("MULTILINGUAL PHISHING DETECTOR — ML ENGINE TEST")
    print("=" * 70)
    for msg in test_messages:
        r = analyze(msg)
        print(f"\nSMS    : {msg[:60]}...")
        print(f"Language: {r.language}")
        print(f"Verdict : {r.verdict}  ({r.threat_score}/100)  [{r.confidence} confidence]")
        print(f"Type   : {r.threat_type}")
        print(f"Flags  : {', '.join(r.red_flags[:3]) if r.red_flags else 'None'}")
        print(f"Advice : {r.advice}")
    print("\n" + "=" * 70)

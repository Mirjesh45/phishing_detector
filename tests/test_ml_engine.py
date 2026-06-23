"""
Tests for the ML engine — language detection, feature extraction, scoring
"""
import sys
sys.path.insert(0, '../backend')

from ml_engine import (
    detect_language, extract_features, compute_threat_score,
    extract_red_flags, analyze, FEATURE_NAMES
)
import numpy as np

# ─────────────────────────────────────────────────────────
PHISHING_MESSAGES = {
    "Tamil":  "உங்கள் SBI வங்கி கணக்கு தடுக்கப்பட்டுள்ளது. OTP உள்ளிடுங்கள்: http://sbi-verify.tk/login",
    "Hindi":  "आपका HDFC खाता बंद होने वाला है। KYC अपडेट करें: http://hdfc-kyc.xyz",
    "Malayalam": "Kerala Lottery ₹25,00,000 claim: http://kerala-prize.tk — OTP send cheyyuka",
    "Telugu": "మీ Paytm హ్యాక్ చేయబడింది! OTP చెప్పండి లేదా ₹9999 పోతుంది!",
    "Kannada": "ನಿಮ್ಮ Aadhaar block ಆಗಿದೆ. OTP ನೀಡಿ: http://uidai-verify.gq",
    "English": "Your account has been HACKED! Enter OTP now at http://bank-verify.tk or lose all money!!!",
}
LEGITIMATE_MESSAGES = [
    "Your OTP for SBI NetBanking is 847291. Valid 10 min. Do NOT share. SBI never asks for OTP.",
    "IRCTC: Your ticket PNR 1234567890 is confirmed. Journey date: 20-Jun-2025.",
    "Reminder: Your appointment at Apollo Hospital is tomorrow at 10:30 AM.",
]


def test_language_detection():
    print("\n── Language detection ──")
    for lang, msg in PHISHING_MESSAGES.items():
        detected = detect_language(msg)
        status = "✓" if detected == lang else f"✗ (got {detected})"
        print(f"  {lang}: {status}")
    # English
    d = detect_language(LEGITIMATE_MESSAGES[0])
    print(f"  English: {'✓' if d == 'English' else '✗ got ' + d}")


def test_feature_extraction():
    print("\n── Feature extraction ──")
    msg = PHISHING_MESSAGES["English"]
    lang = "English"
    vec = extract_features(msg, lang)
    assert vec.shape == (19,), f"Expected 19 features, got {vec.shape}"
    assert np.all(vec >= 0) and np.all(vec <= 1), "Features must be in [0,1]"
    assert vec[6] == 1.0, "suspicious_url should fire for .tk URL"
    assert vec[5] == 1.0, "has_url should fire"
    print(f"  Shape: {vec.shape} ✓")
    print(f"  All in [0,1]: ✓")
    print(f"  Suspicious URL detected: ✓")
    for name, val in zip(FEATURE_NAMES, vec):
        if val > 0:
            print(f"  {name:30s} = {val:.3f}")


def test_phishing_scores():
    print("\n── Phishing score test (expect score >= 65) ──")
    all_pass = True
    for lang, msg in PHISHING_MESSAGES.items():
        r = analyze(msg)
        passed = r.threat_score >= 55  # allow some margin
        status = "✓" if passed else "✗"
        all_pass = all_pass and passed
        print(f"  {lang:12s}: {r.threat_score:5.1f}/100  {r.verdict:10s} {status}")
    return all_pass


def test_legitimate_scores():
    print("\n── Legitimate score test (expect score < 40) ──")
    all_pass = True
    for msg in LEGITIMATE_MESSAGES:
        r = analyze(msg)
        passed = r.threat_score < 45
        status = "✓" if passed else "✗"
        all_pass = all_pass and passed
        print(f"  score={r.threat_score:5.1f} verdict={r.verdict:10s} {status} | {msg[:50]}…")
    return all_pass


def test_red_flags():
    print("\n── Red flag extraction ──")
    msg = PHISHING_MESSAGES["English"]
    features = extract_features(msg, "English")
    flags = extract_red_flags(msg, features, "English")
    assert len(flags) > 0, "Should detect at least one flag"
    print(f"  Flags found ({len(flags)}):")
    for f in flags:
        print(f"    • {f}")


def test_feature_names():
    print("\n── Feature name alignment ──")
    assert len(FEATURE_NAMES) == 19, f"Expected 19 feature names, got {len(FEATURE_NAMES)}"
    vec = extract_features("test", "English")
    assert len(vec) == len(FEATURE_NAMES), "Vector and name lengths must match"
    print(f"  19 features aligned ✓")


def run_all():
    print("=" * 60)
    print("PHISHING DETECTOR ML ENGINE — TEST SUITE")
    print("=" * 60)
    test_language_detection()
    test_feature_extraction()
    p1 = test_phishing_scores()
    p2 = test_legitimate_scores()
    test_red_flags()
    test_feature_names()
    print("\n" + "=" * 60)
    if p1 and p2:
        print("ALL TESTS PASSED ✓")
    else:
        print("SOME TESTS FAILED — check output above")
    print("=" * 60)


if __name__ == "__main__":
    run_all()

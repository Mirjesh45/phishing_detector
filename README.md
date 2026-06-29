# PhishGuard — Multilingual SMS Phishing Detector

AI/ML-powered phishing detection for Indian language SMS messages.
Supports Tamil, Hindi, Malayalam, Telugu, Kannada, English, and Hinglish.

---

## Architecture

```
frontend/index.html       ← Standalone HTML+CSS+JS UI
backend/ml_engine.py      ← Core ML pipeline (NumPy feature engineering)
backend/api.py            ← FastAPI REST server
database/schema.sql       ← Supabase PostgreSQL schema + triggers + views
tests/test_ml_engine.py   ← Unit tests
```

---

## ML Pipeline

```
SMS text input
     │
     ▼
Language detection       (Unicode script block analysis)
     │
     ▼
Feature extraction        (19-dimensional NumPy vector)
 ├─ Text stats            char count, caps ratio, digit ratio
 ├─ URL analysis          presence, suspicious TLDs, raw IPs
 ├─ Keyword matching      multilingual phishing lexicon
 ├─ Urgency detection     regex patterns across 6 languages
 ├─ Sensitive data req    OTP/PIN/password solicitation
 ├─ Impersonation         bank/govt/payment app names
 └─ Script mixing         obfuscation via script switching
     │
     ▼
Weighted dot product      W · features + bias → logit
     │
     ▼
Sigmoid activation        → probability [0, 1]
     │
     ▼
Threat score (0-100)
  0–34   → LEGITIMATE
  35–64  → SUSPICIOUS
  65–100 → PHISHING
     │
     ▼
Red flag extraction + classification + advice generation
```

---

## Feature Vector (19 dimensions)

| # | Feature               | Description                            |
|---|-----------------------|----------------------------------------|
| 0 | char_count            | Message length (normalized /500)       |
| 1 | word_count            | Word count (normalized /100)           |
| 2 | caps_ratio            | Fraction of uppercase letters          |
| 3 | digit_ratio           | Fraction of digits                     |
| 4 | special_char_ratio    | Fraction of special characters         |
| 5 | has_url               | Any URL present                        |
| 6 | suspicious_url        | Malicious TLD or raw IP URL            |
| 7 | url_count             | Number of URLs (normalized)            |
| 8 | phishing_kw_count     | Phishing keyword matches               |
| 9 | phishing_kw_density   | Keywords per word                      |
|10 | urgency_score         | Urgency pattern matches                |
|11 | sensitive_data_req    | OTP/PIN/password solicitation detected |
|12 | impersonation_score   | Bank/govt entity name detected         |
|13 | exclamation_count     | Number of ! marks                      |
|14 | question_count        | Number of ? marks                      |
|15 | has_phone_number      | Indian mobile number present           |
|16 | has_amount            | Rupee/currency amount present          |
|17 | is_multilingual       | Multiple scripts in one message        |
|18 | script_mixing         | Degree of script mixing                |

---

## Setup

### 1. Backend

```bash
cd phishing-detector
pip install -r requirements.txt

# Set environment variables
export SUPABASE_URL=https://your-project.supabase.co
export SUPABASE_KEY=your-anon-key

# Run the API server
uvicorn backend.api:app --reload --port 8000
```

### 2. Database (Supabase)

1. Create a new project at supabase.com
2. Open the SQL editor
3. Run `database/schema.sql` to create all tables, indexes, views and triggers

### 3. Frontend

Open `frontend/index.html` in any browser.
The frontend works standalone (uses local JS ML fallback if the API is offline).

To point at a deployed backend, update `API_URL` in `frontend/index.html`:
```javascript
const API_URL = 'https://your-api-domain.com';
```

### 4. Tests

```bash
cd tests
python test_ml_engine.py
```

---

## API Reference

### POST /analyze
```json
Request:  { "text": "Your SMS here" }

Response: {
  "scan_id": "uuid",
  "timestamp": "2025-06-19T...",
  "language": "Tamil",
  "verdict": "PHISHING",
  "threat_score": 87.3,
  "threat_type": "Credential harvesting",
  "red_flags": ["Suspicious URL detected", "Requesting OTP"],
  "feature_vector": [0.12, 0.08, ...],
  "analysis": "This Tamil message...",
  "advice": "Never share OTPs...",
  "confidence": "High"
}
```

### GET /history?limit=20&verdict=PHISHING
Returns recent scan history with filters.

### GET /stats
Returns aggregate statistics: counts, avg score, language breakdown.

### GET /health
Returns server health and Supabase connection status.

---

## Languages Supported

| Language   | Script      | Detection method         |
|------------|-------------|--------------------------|
| Tamil      | Tamil       | Unicode U+0B80–U+0BFF    |
| Hindi      | Devanagari  | Unicode U+0900–U+097F    |
| Malayalam  | Malayalam   | Unicode U+0D00–U+0D7F    |
| Telugu     | Telugu      | Unicode U+0C00–U+0C7F    |
| Kannada    | Kannada     | Unicode U+0C80–U+0CFF    |
| English    | Latin       | Fallback                 |
| Hinglish   | Latin+Hindi | Keyword heuristic        |

---

## Report Phishing

- **TRAI DND**: 1909
- **Cyber Crime Portal**: https://cybercrime.gov.in
- **CERT-In**: https://www.cert-in.org.in
# phishing_message_detector

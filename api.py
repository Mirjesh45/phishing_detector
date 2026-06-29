"""
FastAPI server — Multilingual Phishing Detector API
Endpoints: POST /analyze, GET /history, GET /stats
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from datetime import datetime
from typing import List, Optional
import uuid
import json

from ml_engine import analyze, AnalysisResult
from dataclasses import asdict

# ── Optional Supabase integration ──
try:
    from supabase import create_client
    import os
    SUPABASE_URL = os.getenv("SUPABASE_URL", "")
    SUPABASE_KEY = os.getenv("SUPABASE_KEY", "")
    supabase = create_client(SUPABASE_URL, SUPABASE_KEY) if SUPABASE_URL else None
except ImportError:
    supabase = None

# ─────────────────────────────────────────────
app = FastAPI(
    title="Multilingual SMS Phishing Detector",
    description="ML-powered phishing detection for Indian language SMS",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory scan log (fallback when Supabase not configured)
scan_log: List[dict] = []


# ─────────────────────────────────────────────
# SCHEMAS
# ─────────────────────────────────────────────

class SMSRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000, description="SMS message to analyze")
    user_id: Optional[str] = Field(None, description="Optional user identifier")

class AnalyzeResponse(BaseModel):
    scan_id: str
    timestamp: str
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


# ─────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────

@app.get("/")
def root():
    return {"status": "ok", "service": "Multilingual Phishing Detector", "version": "1.0.0"}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze_sms(req: SMSRequest):
    """Analyze an SMS message for phishing threats."""
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="SMS text cannot be empty")

    result: AnalysisResult = analyze(req.text)
    scan_id = str(uuid.uuid4())
    timestamp = datetime.utcnow().isoformat()

    record = {
        "scan_id": scan_id,
        "timestamp": timestamp,
        "sms_text": req.text,
        "user_id": req.user_id,
        **asdict(result)
    }

    # Persist to Supabase if configured
    if supabase:
        try:
            supabase.table("scans").insert({
                "id": scan_id,
                "created_at": timestamp,
                "sms_text": req.text,
                "language": result.language,
                "verdict": result.verdict,
                "threat_score": result.threat_score,
                "threat_type": result.threat_type,
                "red_flags": result.red_flags,
                "feature_vector": result.feature_vector,
                "analysis": result.analysis,
                "confidence": result.confidence,
                "user_id": req.user_id,
            }).execute()
        except Exception as e:
            print(f"Supabase write error: {e}")

    scan_log.append(record)
    if len(scan_log) > 500:
        scan_log.pop(0)

    return AnalyzeResponse(scan_id=scan_id, timestamp=timestamp, **asdict(result))


@app.get("/history")
def get_history(limit: int = 20, verdict: Optional[str] = None):
    """Return recent scan history, optionally filtered by verdict."""
    logs = scan_log[-limit:][::-1]
    if verdict:
        logs = [l for l in logs if l.get("verdict") == verdict.upper()]
    return {
        "total": len(scan_log),
        "returned": len(logs),
        "scans": [
            {
                "scan_id": l["scan_id"],
                "timestamp": l["timestamp"],
                "verdict": l["verdict"],
                "threat_score": l["threat_score"],
                "language": l["language"],
                "sms_preview": l["sms_text"][:80],
            }
            for l in logs
        ]
    }


@app.get("/stats")
def get_stats():
    """Aggregate statistics over all scans in session."""
    if not scan_log:
        return {"message": "No scans yet"}

    scores = [s["threat_score"] for s in scan_log]
    verdicts = [s["verdict"] for s in scan_log]
    languages = [s["language"] for s in scan_log]

    import numpy as np
    return {
        "total_scans": len(scan_log),
        "phishing_count": verdicts.count("PHISHING"),
        "suspicious_count": verdicts.count("SUSPICIOUS"),
        "legitimate_count": verdicts.count("LEGITIMATE"),
        "avg_threat_score": round(float(np.mean(scores)), 1),
        "max_threat_score": round(float(np.max(scores)), 1),
        "language_distribution": {
            lang: languages.count(lang)
            for lang in set(languages)
        },
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "supabase_connected": supabase is not None,
        "scans_in_memory": len(scan_log),
    }

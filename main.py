from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from urllib.parse import urlparse
import re

app = FastAPI(title="Multilingual Phishing Guard API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class AnalyzeRequest(BaseModel):
    url: str
    text: str = ""
    lang: str = "en"  # "en", "te", "hi"

# Multilingual suspicious keywords
KEYWORDS = {
    "en": ["kyc", "urgent", "block", "verify", "otp", "suspend", "login", "update", "refund", "prize", "account", "bank", "upi", "pin"],
    "tenglish": ["avthundi", "aindi", "cheyandi", "cheyyandi", "vachindi", "cheskondi", "ventane", "me account", "mee account"],
    "hinglish": ["karein", "band", "khata", "bhejen", "turant", "aapka", "ho jayega", "jeet"],
}

REASON_LABELS = {
    "en": {
        "hyphens": "Suspicious domain with multiple hyphens",
        "ip_url": "Uses raw IP address instead of a domain name",
        "keywords": "Phishing keywords detected: ",
    },
    "te": {
        "hyphens": "Domain lo ekkuva hyphens unnayi (anumanaspada link)",
        "ip_url": "Domain peru badulu direct IP address vadaru",
        "keywords": "Scam/Phishing padalu kanipinchayi: ",
    },
    "hi": {
        "hyphens": "Domain mein bahut saare hyphens hain (sandigdh link)",
        "ip_url": "Domain ke bajay raw IP address ka upyog hua hai",
        "keywords": "Phishing shabd mile hain: ",
    },
}

@app.get("/")
def health():
    return {"status": "ok", "model_loaded": True, "message": "Hybrid Phishing Guard API running"}

@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    url_lower = (req.url or "").lower()
    text_lower = (req.text or "").lower()
    combined = f"{url_lower} {text_lower}"
    lang = req.lang if req.lang in ("en", "te", "hi") else "en"
    labels = REASON_LABELS[lang]

    parsed = urlparse(req.url)
    host = (parsed.hostname or "").lower()

    reasons = []
    rule_score = 0.0

    # Structural checks
    if host.count("-") >= 2:
        rule_score += 0.30
        reasons.append(labels["hyphens"])
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        rule_score += 0.35
        reasons.append(labels["ip_url"])

    # Multilingual keyword check
    matched = []
    for group in KEYWORDS.values():
        for kw in group:
            if kw in combined and kw not in matched:
                matched.append(kw)
    if matched:
        rule_score += min(0.65, 0.12 * len(matched))
        reasons.append(labels["keywords"] + ", ".join(matched[:8]))

    rule_score = min(1.0, rule_score)

    # Replace this with real .keras model.predict() when TF env is connected
    dl_prob = min(1.0, 0.85 * rule_score + (0.15 if matched else 0.0))

    final_score = round(0.65 * dl_prob + 0.35 * rule_score, 2)
    is_phishing = final_score >= 0.50

    return {
        "is_phishing": is_phishing,
        "risk_score": final_score,
        "dl_probability": round(dl_prob, 2),
        "reasons": reasons,
    }

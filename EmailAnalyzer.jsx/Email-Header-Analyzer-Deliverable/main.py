from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from analyzer.header_parser import parse_email_header
from analyzer.sender_analyzer import analyze_sender
from analyzer.authentication import extract_authentication_results
from analyzer.spoofing_detector import detect_spoofing
from analyzer.risk_score import calculate_risk_score
from analyzer.ip_analyzer import analyze_received_headers
from analyzer.domain_analyzer import analyze_display_name


# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI(
    title="Email Header Analyzer",
    description="Cybersecurity Email Header Analysis API",
    version="1.0.0"
)


# ============================================================
# CORS
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# REQUEST MODEL
# ============================================================

class EmailHeaderRequest(BaseModel):
    raw_header: str


# ============================================================
# HOME / API STATUS
# ============================================================

@app.get("/")
def home():
    return {
        "message": "Email Header Analyzer API is running"
    }


# ============================================================
# EMAIL HEADER ANALYSIS
# ============================================================

@app.post("/analyze/header")
def analyze_header(request: EmailHeaderRequest):

    try:

        # ----------------------------------------------------
        # 1. Parse basic email headers
        # ----------------------------------------------------

        headers = parse_email_header(
            request.raw_header
        )


        # ----------------------------------------------------
        # 2. Analyze sender information
        # ----------------------------------------------------

        sender_analysis = analyze_sender(
            headers
        )


        # ----------------------------------------------------
        # 3. Analyze SPF, DKIM and DMARC
        # ----------------------------------------------------

        authentication = extract_authentication_results(
            request.raw_header
        )


        # ----------------------------------------------------
        # 4. Detect spoofing indicators
        # ----------------------------------------------------

        spoofing_indicators = detect_spoofing(
            headers,
            sender_analysis,
            authentication
        )


        # ----------------------------------------------------
        # 5. Analyze received headers and IP addresses
        # ----------------------------------------------------

        ip_analysis = analyze_received_headers(
            request.raw_header
        )


        # ----------------------------------------------------
        # 6. Analyze sender display name
        # ----------------------------------------------------

        display_name_indicators = analyze_display_name(
            sender_analysis["sender"]
        )


        # Add display-name findings
        spoofing_indicators.extend(
            display_name_indicators
        )


        # ----------------------------------------------------
        # 7. Calculate final risk
        # ----------------------------------------------------

        risk_analysis = calculate_risk_score(
            authentication,
            spoofing_indicators
        )


        # ----------------------------------------------------
        # FINAL RESULT
        # ----------------------------------------------------

        return {

            "status": "success",

            "header_analysis": headers,

            "sender_analysis": sender_analysis,

            "authentication": authentication,

            "ip_analysis": ip_analysis,

            "spoofing_indicators": spoofing_indicators,

            "risk_analysis": risk_analysis
        }


    except Exception as e:

        return {
            "status": "error",
            "error": str(e)
        }
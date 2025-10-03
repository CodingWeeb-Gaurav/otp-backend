# main.py
import os
import hmac
import hashlib
import secrets
import smtplib
from email.message import EmailMessage

import asyncio
from fastapi import FastAPI, BackgroundTasks, Request, HTTPException, status
from pydantic import BaseModel, EmailStr
import redis.asyncio as redis_lib
from starlette.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

# --- Load env ---
load_dotenv()

# --- Config from env ---
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "465"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
EMAIL_FROM = os.getenv("EMAIL_FROM", SMTP_USERNAME)
OTP_TTL_SECONDS = int(os.getenv("OTP_TTL_SECONDS", "300"))        # 5 min
# Bound OTP digits to [1, 10]
try:
    OTP_DIGITS = max(1, min(int(os.getenv("OTP_DIGITS", "6")), 10))
except ValueError:
    OTP_DIGITS = 6
HMAC_SECRET = os.getenv("HMAC_SECRET", None)                     # MUST set in prod
RATE_LIMIT_EMAIL_PER_HOUR = int(os.getenv("RATE_LIMIT_EMAIL_PER_HOUR", "10"))
RATE_LIMIT_IP_PER_HOUR = int(os.getenv("RATE_LIMIT_IP_PER_HOUR", "60"))
MAX_VERIFY_ATTEMPTS = int(os.getenv("MAX_VERIFY_ATTEMPTS", "5"))
ENV = os.getenv("ENV", "development")

# Strict only in production; allow dev fallback
if not HMAC_SECRET and ENV.lower() == "production":
    raise RuntimeError("HMAC_SECRET must be set in environment")
if not HMAC_SECRET:
    # Safe fallback for local development only
    HMAC_SECRET = "dev-only-secret"

app = FastAPI(title="Secure OTP Service")

# Allow your frontend origins only (change for production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[os.getenv("CORS_ORIGIN", "http://localhost:3000")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pydantic models
class EmailRequest(BaseModel):
    email: EmailStr

class VerifyRequest(BaseModel):
    email: EmailStr
    otp: str

# Redis client
redis = None

@app.on_event("startup")
async def startup():
    global redis
    redis = redis_lib.from_url(REDIS_URL, decode_responses=True)

@app.on_event("shutdown")
async def shutdown():
    global redis
    if redis:
        # Try to gracefully close redis client across versions
        close_method = getattr(redis, "aclose", None)
        if callable(close_method):
            await close_method()
        else:
            close_method = getattr(redis, "close", None)
            if callable(close_method):
                res = close_method()
                if hasattr(res, "__await__"):
                    await res

# Helpers
def generate_otp(digits: int = OTP_DIGITS) -> str:
    """Generate a cryptographically secure numeric OTP with `digits` length."""
    range_end = 10 ** digits
    # Use secrets.randbelow for uniformity
    val = secrets.randbelow(range_end - (10 ** (digits - 1))) + 10 ** (digits - 1)
    return str(val)

def make_hmac(email: str, otp: str, secret: str) -> str:
    """Return hex HMAC of email||otp using secret (SHA256)."""
    msg = f"{email}|{otp}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()

def constant_time_compare(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)

async def send_email_smtp(to_email: str, subject: str, body: str):
    """Sends email synchronously in a background thread (simple)."""
    def _send():
        # Fallback for local dev when SMTP creds are not set
        if not SMTP_USERNAME or not SMTP_PASSWORD:
            print(f"[DEV EMAIL] To: {to_email} | Subject: {subject}\n{body}")
            return
        msg = EmailMessage()
        msg["From"] = EMAIL_FROM
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.set_content(body)
        if SMTP_PORT == 465:
            server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=10)
        else:
            server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10)
            server.starttls()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()

    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, _send)

# Rate limit helpers using Redis
async def incr_with_expiry(key: str, expiry_seconds: int):
    """Increment a counter and set expiry if new."""
    cur = await redis.incr(key)
    if cur == 1:
        await redis.expire(key, expiry_seconds)
    return cur

# Endpoint: send OTP
@app.post("/send-otp")
async def send_otp(req: EmailRequest, background_tasks: BackgroundTasks, request: Request):
    ip = request.client.host or "unknown"

    # Rate limit checks
    email_rl_key = f"rl:email:{req.email}"
    ip_rl_key = f"rl:ip:{ip}"
    email_count = await incr_with_expiry(email_rl_key, 3600)  # count per hour
    ip_count = await incr_with_expiry(ip_rl_key, 3600)
    if email_count > RATE_LIMIT_EMAIL_PER_HOUR:
        raise HTTPException(status_code=429, detail="Too many OTP requests for this email. Try later.")
    if ip_count > RATE_LIMIT_IP_PER_HOUR:
        raise HTTPException(status_code=429, detail="Too many requests from your IP. Try later.")

    # Generate and store HMAC(hash) of OTP in Redis with TTL
    otp = generate_otp()
    otp_hmac = make_hmac(req.email, otp, HMAC_SECRET)
    otp_key = f"otp:{req.email}"
    attempts_key = f"otp:attempts:{req.email}"

    # Store hashed OTP and TTL. Overwrite previous OTP (single active OTP).
    await redis.set(otp_key, otp_hmac, ex=OTP_TTL_SECONDS)
    # Reset verify attempts
    await redis.set(attempts_key, 0, ex=OTP_TTL_SECONDS)

    # Prepare email body (avoid leaking internal details)
    body = (
        f"Your verification code is: {otp}\n\n"
        f"This code will expire in {OTP_TTL_SECONDS // 60} minutes.\n"
        "If you did not request this code, please ignore this email."
    )

    # Send email in background
    background_tasks.add_task(send_email_smtp, req.email, "Your OTP Code", body)

    # Respond with generic message (avoid email enumeration)
    return {"message": "If the email is registered and reachable, a verification code was sent."}

# Endpoint: verify OTP
@app.post("/verify-otp")
async def verify_otp(req: VerifyRequest):
    otp_key = f"otp:{req.email}"
    attempts_key = f"otp:attempts:{req.email}"
    blocked_key = f"otp:blocked:{req.email}"

    # Check if blocked because of too many attempts
    if await redis.get(blocked_key):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Please request a new OTP after some time.")

    stored_hmac = await redis.get(otp_key)
    if not stored_hmac:
        # Do not reveal whether expired or never issued
        raise HTTPException(status_code=400, detail="Invalid or expired OTP.")

    # Constant-time comparison of HMACs
    provided_hmac = make_hmac(req.email, req.otp, HMAC_SECRET)
    if constant_time_compare(stored_hmac, provided_hmac):
        # Successful: consume OTP (delete), reset attempts
        await redis.delete(otp_key)
        await redis.delete(attempts_key)
        # Here you can create a session token / JWT for the frontend
        # Example: return a short-lived session token (recommend JWT)
        return {"message": "OTP verified", "ok": True}
    else:
        # Increment attempts and possibly block
        attempts = await redis.incr(attempts_key)
        # Set expiry for attempts counter if wasn't present
        ttl = await redis.ttl(attempts_key)
        if ttl == -1:
            await redis.expire(attempts_key, OTP_TTL_SECONDS)
        if attempts >= MAX_VERIFY_ATTEMPTS:
            # block this email for OTP_TTL_SECONDS to prevent brute force
            await redis.set(blocked_key, "1", ex=OTP_TTL_SECONDS)
            await redis.delete(otp_key)  # consume OTP to require new request
            raise HTTPException(status_code=429, detail="Too many failed attempts. Request a new OTP.")
        raise HTTPException(status_code=400, detail="Invalid OTP.")

# Health endpoint
@app.get("/healthz")
async def healthz():
    try:
        pong = await redis.ping()
        return {"status": "ok", "redis": bool(pong)}
    except Exception:
        raise HTTPException(status_code=503, detail="Redis unavailable")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        reload=(ENV.lower() != "production"),
    )

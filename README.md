## Secure OTP Service (FastAPI)

A minimal OTP (One-Time Password) service with email delivery, Redis-backed storage, HMAC-protected OTPs, rate limits, and verification API.

### Features
- HMAC-secured OTP storage (no plain OTPs in Redis)
- Per-email and per-IP rate limiting
- Attempt counter with temporary blocking
- CORS configured for frontend
- Health endpoint at `/healthz`
- Dev-friendly SMTP fallback (logs emails when creds absent)

### Requirements
- Python 3.9+
- Redis server

### Setup
1. Create and activate a virtualenv.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Create a `.env` file (see example below) next to `main.py`.
4. Run Redis locally or via Docker:
   ```bash
   docker run -p 6379:6379 redis:7-alpine
   ```

### .env example
```env
# Redis connection
REDIS_URL=redis://localhost:6379/0

# SMTP settings (replace with actual credentials)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=example@example.com
SMTP_PASSWORD=app-password-here
EMAIL_FROM=example@example.com

# OTP settings
OTP_TTL_SECONDS=300
OTP_DIGITS=6

# HMAC secret for secure OTP storage (set a strong random value in production)
HMAC_SECRET=replace-with-strong-secret

# Rate limiting
RATE_LIMIT_EMAIL_PER_HOUR=10
RATE_LIMIT_IP_PER_HOUR=60
MAX_VERIFY_ATTEMPTS=5

# Frontend origin for CORS
CORS_ORIGIN=http://localhost:3000

# Environment (development|production)
ENV=development
```

Notes:
- In development, if `HMAC_SECRET` is not provided, a dev-only fallback is used.
- If `SMTP_USERNAME` or `SMTP_PASSWORD` are missing, emails are printed to console.
- In production, set `ENV=production` and provide all required secrets.

### Run

Using uvicorn CLI:
```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Or run the module directly (enabled entrypoint in `main.py`):
```bash
python main.py
```

### Docker deployment

Build and run with Redis via compose:
```bash
docker compose up --build
```

This starts:
- `redis` on port 6379
- `app` on `http://localhost:8000`

Your `.env` is loaded automatically, with `REDIS_URL` overridden to use the compose network (`redis://redis:6379/0`).

### API

- `POST /send-otp`
  - Body:
    ```json
    { "email": "user@example.com" }
    ```
  - Response: generic success message.

- `POST /verify-otp`
  - Body:
    ```json
    { "email": "user@example.com", "otp": "123456" }
    ```
  - Response on success: `{ "message": "OTP verified", "ok": true }`

- `GET /healthz`
  - Response: `{ "status": "ok", "redis": true }` when healthy.

### curl tests

1) Send OTP to your email:
```bash
curl -X POST http://localhost:8000/send-otp \
  -H "Content-Type: application/json" \
  -d '{"email": "you@example.com"}'
```

2) Check your email for the 6-digit code, then verify:
```bash
curl -X POST http://localhost:8000/verify-otp \
  -H "Content-Type: application/json" \
  -d '{"email": "you@example.com", "otp": "123456"}'
```

Success returns:
```json
{ "message": "OTP verified", "ok": true }
```

### Notes on Redis Client
- This project currently uses `aioredis==2.0.1`. The recommended modern client is `redis` (redis-py) with `redis.asyncio`. Migration can be done later if desired.

### Testing ideas
- Happy path: request OTP then verify
- Rate limit triggers per email and IP
- Invalid/expired OTP behavior and attempt blocking

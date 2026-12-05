# PORTAL — Telegram Mini App / Stage 2

## Included
- Telegram Web App SDK initialization (`ready`, `expand`, theme integration).
- Server-side HMAC-SHA-256 validation of raw Telegram `initData`.
- SQLite user registration/update keyed by Telegram user ID.
- Random opaque sessions; only SHA-256 hashes of session tokens are stored.
- `/api/me`, `/api/logout`, `/api/health`.
- Telegram account profile panel.

## Run locally (Python 3.10+)
```bash
python -m venv .venv
# Windows PowerShell
.venv\\Scripts\\Activate.ps1
# macOS/Linux
source .venv/bin/activate
pip install -r requirements.txt
```

Set `BOT_TOKEN` on the server (never in frontend JavaScript or source control):
```powershell
$env:BOT_TOKEN="123456:YOUR_REAL_TOKEN"
uvicorn server:app --host 0.0.0.0 --port 8000
```
Then open http://127.0.0.1:8000 for a visual preview. Login requires opening through Telegram.

## Connect the bot
1. Create/select the bot in `@BotFather`; keep its token private.
2. Deploy this app to an HTTPS domain.
3. Configure the Mini App URL / menu button URL for the bot in BotFather.
4. Launch the Mini App inside Telegram. The client posts `Telegram.WebApp.initData` to `/api/auth/telegram`.
5. The backend verifies the signature and freshness, then upserts the user in SQLite.

## Production checklist
- HTTPS is required.
- Configure secrets using the hosting provider's secret manager.
- Add rate limiting, monitoring, database backups, and origin/CSRF protections.
- This stage does not yet implement NFT custody, blockchain transfers, payment, or order fulfillment.

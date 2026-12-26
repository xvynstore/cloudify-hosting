# Cloudify Hosting — Runtime MVP

Responsive admin/user panel for Discord BotJS projects.

## Included
- Admin and user accounts, password hashing, SQLite database.
- User registration/login.
- Per-user hosting records; admin sees all.
- Upload ZIP (25 MB limit), safely rejects traversal paths, requires root `index.js`.
- Basic file browser and text editor (512 KB limit).
- Start/Stop/Restart through Docker (when enabled).
- Recent Docker logs.
- Container limits: 256 MB RAM, 0.5 CPU, 100 PIDs, dropped Linux capabilities, no-new-privileges.
- Mobile-first dashboard and Cloudify Store logo.

## Important limitations / security
This is an MVP, not a hardened commercial multi-tenant hosting platform. Uploaded JavaScript is untrusted code. Do not expose it to public users on a valuable server without a security review, stronger isolation (dedicated VM per tenant or sandboxed runtime), rate limits, CSRF protection, persistent session store, HTTPS reverse proxy, backups, quotas, audit logs, and abuse controls. Container limits are basic guardrails, not a complete security boundary. No shell/terminal endpoint is exposed.

This panel does not create free compute. You must supply a Linux VPS/server with Docker. Free-tier availability and usage limits depend on the provider.

## Install on Ubuntu VPS
1. Install Node.js 20+ and Docker Engine using their official instructions.
2. Upload and extract this project on the VPS.
3. Run `cp .env.example .env` and edit `.env`.
4. Set a long random `SESSION_SECRET`, a unique `ADMIN_PASSWORD`, and `ENABLE_DOCKER=true`.
5. Ensure the Node process can access the Docker daemon. **Docker socket access is effectively root-equivalent**; only run this panel on a server you control.
6. Run `npm install`.
7. Run `npm start`.
8. Put the app behind HTTPS (for example, Nginx + a valid TLS certificate) before using it outside localhost.

Default admin username/password come from `.env` (`admin` / example password by default). Change them before first start. If the database already exists, changing env values will not reset the existing admin password.

## Local test
`npm install` then `npm start`, open `http://localhost:3000`.
Set `ENABLE_DOCKER=false` for panel-only testing. Docker actions will be unavailable.

## ZIP project format
The ZIP must contain `index.js` at its root (or inside one single top-level folder). Include `package.json` if the bot has dependencies. Bot token should be supplied via environment variables in a future secrets-management feature; do not hardcode tokens into public project ZIPs.

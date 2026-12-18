# NotMe v1.01 — Email Intelligence & Verification

**Developer:** Hafed Mehdi Salah Eddine — **FOX COMPANY** — Algeria © 2026

NotMe checks whether an email address looks **real or fake**, using **public
signals only**, and explains every point of its verdict with evidence.

## Engines
1. **Syntax** — full format validation (local part, domain labels, TLD).
2. **Local-part analysis** — role-based addresses (admin@, info@…), +tags,
   Gmail dot canonicalization, gibberish/keyboard-pattern/digit heuristics,
   name-like detection.
3. **Domain intelligence** — 1,400+ known disposable-mail domains, free
   providers (Gmail, Yahoo, Outlook, Proton…), typo/impersonation detection
   (gmial.com → gmail.com), unknown TLDs, deep subdomains.
4. **Live DNS** (DNS-over-HTTPS) — MX servers + mail provider identification
   (Google Workspace, Microsoft 365, Zoho, Proton, Djaweb…), SPF strength,
   DMARC policy, DKIM selectors, DNSSEC, NXDOMAIN.
5. **Gravatar** — public avatar/profile linked to the email (strong human signal).
6. **RDAP domain age** — registration date and registrar for custom domains.

## Verdicts
`REAL` · `LIKELY REAL` · `UNCERTAIN` · `SUSPICIOUS` · `LIKELY FAKE` ·
`DISPOSABLE` · `INVALID` — with four separate numbers: **Authenticity**,
**Deliverability**, **Confidence**, **Coverage**.

## Honest limits
NotMe does **not** reveal which apps/accounts an email is registered in, nor
its last activity. That data is private, has no public source, and tools
claiming it abuse password-reset endpoints (account enumeration). NotMe never
does that. For **your own** email, review connected accounts in your official
account settings (e.g. Google Account → Security → Third-party access).

## Run on Termux
```bash
pkg install python unzip -y   # once
unzip notme-v1.00.zip -d notme
cd notme
python3 notme.py                          # interactive console
python3 notme.py check someone@gmail.com  # one email
python3 notme.py batch emails.txt         # list, one per line
python3 notme.py history
python3 notme.py --lang en check a@b.com  # ar (default) / en / fr
```

Stdlib only — no pip installs. Reports (HTML + JSON) are saved in `reports/`,
history in `notme.db` (SQLite). Batch mode also writes a CSV summary.

## Console commands
`check <email>` · just type an email · `batch <file>` · `history` · `stats` ·
`lang ar|en|fr` · `about` · `help` · `exit`

## Changelog
- **v1.01** (2026-12-18): scoring fix — typo/impersonation and disposable-pattern domains no longer collect the +6 custom-domain bonus; confidence is capped at 95% because public signals can never justify 100%.
- **v1.00** (2026-12-18): first release.

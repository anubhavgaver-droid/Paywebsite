PayVerify (multi-user, email + password accounts). Python on Render + Neon database. No Google keys needed.

1. Neon (neon.tech): free project -> Connect -> copy the connection string (postgresql://...) = DATABASE_URL.
2. Upload this folder to a private GitHub repo.
3. Render -> New -> Web Service -> the repo.  Build: pip install -r requirements.txt   Start: python main.py
4. Environment variables (5):
     DATABASE_URL     the Neon connection string
     SESSION_SECRET   any long random text you make up
     ENC_SECRET       another long random text you make up (never change it later)
     ADMIN_KEY        your own password for /admin
     PYTHON_VERSION   3.11.9
5. Open /health (database must say postgres), then open the site, sign up, connect Gmail, make your key.
6. Optional domain: Render > Custom Domains > pay.yourdomain.com, add the CNAME in Cloudflare DNS (DNS only).
Owner page: /admin (users list, new password for someone who forgot it, delete).

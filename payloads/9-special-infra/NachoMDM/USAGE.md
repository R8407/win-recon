# NachoMDM — syntax quickref

Priv: 🟡 target user must be local admin · Rogue infrastructure — you serve, target enrolls. See `README.md` for the full MDM-enrollment flow and TLS cert requirements.

```sh
cd "$(dirname "$0")" && source .venv/bin/activate
.venv/bin/python -m mdmserver --help

# One-shot wizard (expects an existing LE cert in /etc/letsencrypt/live/)
sudo .venv/bin/python -m mdmserver setup

# Then run the server (daemon or interactive — follow README)
```

Config template: `config.example.json`.

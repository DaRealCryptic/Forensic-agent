# IMAP Ingest Configuration

The IMAP fetcher (`modules/email_ingest_imap.py`) expects the following settings before it can download messages into `datasets/emails/`:

| Setting | Where to configure | Example | Notes |
|---------|-------------------|---------|-------|
| `imap_host` | `config.json` | `imap.gmail.com` | IMAP server hostname. |
| `imap_port` | `config.json` | `993` | IMAP server port. Default is 993 for SSL. |
| `imap_ssl`  | `config.json` | `true` | Set to `false` when using STARTTLS or plain connections. |
| `imap_user` | `config.json` | `incident-bot@example.com` | Full username or mailbox login. |
| `imap_password_env` | `config.json` | `IMAP_PASSWORD` | Environment variable that stores the mailbox password or app-specific token. |
| `imap_mailbox` | `config.json` | `INBOX` | Optional: mailbox / folder to poll. |

### Supplying the password

Export the password (or app-specific token) into the environment before running the agent:

```bash
export IMAP_PASSWORD='your-secret-token'
```

You can choose a different environment variable name, just keep `imap_password_env` in sync.

### Minimal step-by-step
1. Edit `config.json` and set the five fields above.
2. Export the password environment variable in the shell that runs the agent.
3. (Optional) Adjust `imap_since_days`, `imap_batch_limit`, or other fetch limits in `config.json`.
4. Execute `python modules/email_ingest_imap.py` (or run the orchestrator) to pull new mail.

The module will now succeed without prompting for interactive credentials and will log saved messages to `logs/email_ingest_imap.jsonl`.

# Security

## Reporting a problem

If you find a security issue, please report it privately to the repository
owner through GitHub's private vulnerability reporting (Security tab →
"Report a vulnerability") instead of opening a public issue.

## Never put real data in an issue

Do **not** open an issue, pull request, discussion, or paste a log that
contains:

- Real phone numbers (yours or anyone else's)
- API keys, tokens, passwords, or database URLs with credentials
- Chat contents, contact names, message logs, or pairing codes
- Device-store database dumps or backups

Redact first, use clearly fake example numbers (for example
`15551234567`), and describe the shape of the problem instead. Maintainers
may close and delete reports that contain personal data, to protect the
people in them.

## Deployment hygiene

- Set `GATEWAY_API_KEY` and database passwords through the environment or
  a secret store only — never in a config file you commit.
- `config.json`, `.env`, `*.db`, and logs are git-ignored for a reason.
  Keep them that way in forks.
- Back up the device database like a credential: anyone with it has the
  linked-device session.

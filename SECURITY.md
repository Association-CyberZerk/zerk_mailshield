# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please do **not** open a public issue. Use GitHub's private reporting instead ("Security" tab › "Report a vulnerability") or write to **contact@association-cyberzerk.fr** with "Mail Shield security" in the subject.

Include the version, a description of the issue and, if possible, the steps to reproduce it. We acknowledge reports within 5 working days and keep you informed until a fix is released. We are happy to credit you in the release notes.

## Scope notes

- Mail Shield stores the IMAP and SMTP passwords and the API keys encrypted with the Nextcloud instance secret.
- Message bodies are not stored in the database: only headers, verdicts, links and reasons are.
- Only attachment fingerprints (SHA-256) are sent to reputation services, never the files.

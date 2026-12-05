# CyberZerk Mail Shield

**Protect and sort a shared mailbox, right inside Nextcloud.**

Many small organisations run on a single mailbox that receives several aliases: `contact@`, `president@`, `partners@`, `billing@`… Everyone sees everything, spam piles up, phishing slips through and DMARC reports bury the real mail.

Mail Shield fixes that. It watches the shared IMAP mailbox and, for every new message, decides where it belongs and whether it can be trusted. Folders and tags are written on the IMAP server, so the result shows up as is in Nextcloud Mail, on phones and in any mail client.

[![Nextcloud 32–35](https://img.shields.io/badge/Nextcloud-32%E2%80%9335-0082c9)](https://apps.nextcloud.com/apps/zerk_mailshield)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)

![CyberZerk Mail Shield](screenshots/hero.png)

## Features

**Filing per alias**
- Each message goes to the folder of the alias it was sent to (`People/Alice`, `Partners/Acme`…). A message sent to several aliases gets a copy in each folder.
- The recipient is taken from the envelope headers first (`X-Original-To`, `Delivered-To`), then `To`/`Cc`, then `Received: … for <alias>`, so blind copies land in the right place too.
- Your own **sorting rules** (sender, subject, recipient) run before the per-alias filing, and can be applied to mail already in a folder.
- Addresses handled by another tool (a recruitment platform, a ticketing system…) can be ignored entirely.

**Anti-spam and anti-phishing you can read**
- Every verdict comes with its reasons: SPF/DKIM/DMARC results, spoofing of your domains, CEO fraud, display-name tricks, links whose text shows another site, shortened or IP links, phishing wording, dangerous attachments (executables, macros, disguised names, executables hidden in archives)…
- Three levels: *Suspect* (tagged, stays with the recipient), *Spam* and *Dangerous* (moved to quarantine).
- Allow and block lists, adjustable thresholds, and a dry-run mode to tune everything before a single message is moved.

**Link and attachment reputation**
- [URLhaus](https://urlhaus.abuse.ch/) (free), [VirusTotal](https://www.virustotal.com/) and the [ANY.RUN](https://any.run/) sandbox.
- Tracking links are unwrapped and their real destination is checked.
- Attachments are checked by SHA-256 only: the file never leaves your server.
- A link reported as malicious after delivery sends the message to quarantine automatically.
- Quotas are enforced and results are cached, so the free VirusTotal tier is enough for a small team.

**Newsletters and privacy**
- Newsletters are detected and tagged, with a one-click **Unsubscribe** button: RFC 8058 one-click when available, otherwise by e-mail, otherwise through the web page.
- Unsubscribing from spam is refused: it would only confirm that your address is alive.
- **Tracking pixels** are detected and shown, so you know who would learn that you opened their mail.

**DMARC reports**
- Aggregate and TLS-RPT reports are filed in a single folder, marked as read and summarised: compliant and failing messages, failing source IPs, reporters.

**Notifications and quarantine**
- Nextcloud notification to the people of the alias when one of their messages is quarantined.
- Weekly digest by e-mail to spot false positives.
- Quarantined mail is released in one click; old quarantine is moved to the Trash after a configurable delay.

**Built for shared teams**
- The Mail Shield page shows each person only the mail of their own aliases, with verdicts and actions. Administrators see everything.
- Human decisions win: a released or quarantined message keeps its verdict.
- Fully translated into English and French.

| Messages | Why a message was quarantined |
|---|---|
| ![Messages](screenshots/messages.png) | ![Details](screenshots/details.png) |
| **Newsletters** | **DMARC reports** |
| ![Newsletters](screenshots/newsletters.png) | ![DMARC](screenshots/dmarc.png) |

## Requirements

- Nextcloud 32 to 35
- PHP 8.1 or later with `openssl`, `mbstring`, `dom` and `zip`
- Nextcloud background jobs set to **Cron** (every 5 minutes recommended)
- An IMAP mailbox. Tested with Hostinger and Dovecot; any server supporting `UIDPLUS` works, `MOVE` and custom keywords are used when available.

## Installation

From the Nextcloud App Store: **Apps › Security › CyberZerk Mail Shield › Download and enable**.

Or manually, from a release tarball:

```bash
cd /var/www/nextcloud/apps            # or custom_apps
tar xzf zerk_mailshield-1.0.3.tar.gz
chown -R www-data:www-data zerk_mailshield
sudo -u www-data php occ app:enable zerk_mailshield
```

## Getting started

1. Open **Administration settings › Mail Shield**.
2. Fill in **Shared mailbox (IMAP)**: server, port, encryption, the full address of the mailbox and its password. Click **Test the IMAP connection**.
3. Under **Aliases and people**, add one line per alias with a name (used as the folder name) and the Nextcloud users who should see its mail. If the main address of the mailbox also receives mail, add it as an alias.
4. Under **Anti-spam › Your domains**, list your domains.
5. Optionally paste your URLhaus, VirusTotal and ANY.RUN keys and test them.
6. Tick **Dry-run mode** and **Enable automatic processing**, then save. For a few days, check the Mail Shield page: verdicts are shown but nothing is moved.
7. When you are happy with the results, untick **Dry-run mode**.

By default only mail arriving after activation is processed. Tick *Also process the messages already in the inbox* to handle the backlog.

## How a message is handled

```
New message (INBOX)
 ├─ sent only to an ignored address ───────────────► left untouched
 ├─ DMARC / TLS-RPT report ────────────────────────► "DMARC reports" (read, summarised)
 ├─ rules score + link and attachment reputation
 │    ├─ dangerous, or score ≥ spam threshold ─────► "Quarantine" + tag
 │    ├─ score ≥ suspect threshold ────────────────► destination folder + "Suspect" tag
 │    └─ otherwise ────────────────────────────────► destination folder
 │         (first matching sorting rule, otherwise the folder of each recipient alias)
 └─ links still being checked ─────────────────────► pending tag, evaluated again later
```

## Command line

| Command | Purpose |
|---|---|
| `occ mailshield:run [--dry-run] [--limit=N] [--force]` | Process new messages now and print each decision |
| `occ mailshield:check [imap smtp virustotal urlhaus anyrun] [-v]` | Test the connections (`-v` lists the IMAP folders) |
| `occ mailshield:aliases [list\|set\|remove] alias@example.com --user=alice --label=Alice` | Manage aliases |
| `occ mailshield:rules [list\|apply] [--folder=…] [--dry-run]` | List the sorting rules, or apply them to existing mail |
| `occ mailshield:folders [list\|move "Old/Path" "New/Path"] [--dry-run]` | List or move folders with their messages and sub-folders |
| `occ mailshield:quarantine digest\|purge [--days=N]` | Send the digest now, or clean up the quarantine |
| `occ mailshield:scan-url https://… [--sandbox]` | Check a link |
| `occ mailshield:reset-cursor --from-uid=0 [--unlock]` | Process the mailbox again, or release a stale lock |

## Reputation services: quotas, costs and privacy

- **URLhaus** is free with an Auth-Key and is queried first, to spare the other quotas.
- **VirusTotal**: the free public API is limited to 4 requests per minute and 500 per day and **must not be used commercially**. Businesses need a premium licence; raise the limits in the settings accordingly. Mail Shield queues links within these limits, checks domains first and the most suspicious links next. Results are cached (7 days for clean links, 30 days for malicious ones).
- **ANY.RUN**: the API requires a paid plan, and Threat Intelligence Lookup has its own licence. Modes: disabled, on demand, automatic reputation lookup, automatic sandbox for doubtful links of messages that already look suspicious.
- **Privacy**
  - Unsubscribe links and links carrying tokens (`token=`, `email=`, long random strings…) are never submitted: only their domain reputation is looked up.
  - A lookup publishes nothing. *Submitting* an unknown link to VirusTotal makes it visible to its community; this can be turned off.
  - Passwords and API keys are encrypted with the instance secret and flagged as sensitive, so they are hidden from `occ config:list` and logs.

## Known limits

- In Nextcloud Mail, anyone who configured the shared mailbox sees every folder. Per-person visibility applies to the Mail Shield page. For strict separation, use separate mailboxes.
- Only the watched folder (INBOX by default) is processed. Mail already classified as junk by your provider is not seen.
- IMAP tags require a server that accepts custom keywords (`occ mailshield:check imap` tells you).

## Professional services

Mail Shield is free and open source, and always will be. **Association CyberZerk** offers paid services for organisations that want it running without the hassle:

- **Installation**: deployment on your Nextcloud, mailbox and DNS review (SPF, DKIM, DMARC), alias mapping.
- **Configuration**: thresholds, sorting rules and allow lists tuned to your traffic during a supervised dry-run period; choice and setup of reputation licences.
- **Support and maintenance**: updates, monitoring of DMARC reports, help with false positives, priority fixes.
- **Training**: phishing awareness sessions for your team, based on the mail you actually receive.

Contact: **contact@association-cyberzerk.fr** · [github.com/Association-CyberZerk](https://github.com/Association-CyberZerk)

## Contributing

Bug reports, translations and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0-or-later](LICENSE). Created by [PercevalFox](https://github.com/PercevalFox) for [Association CyberZerk](https://github.com/Association-CyberZerk).

URLhaus, VirusTotal and ANY.RUN are trademarks of their respective owners. Mail Shield is not affiliated with them.

# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.2] - 2026-12-05

### Fixed
- App Store screenshots now point to the release tag, so each version keeps its own images and the App Store image cache picks them up.

## [1.0.1] - 2026-12-05

### Fixed
- Message list: long subjects and addresses wrap again instead of pushing the verdict and links columns off screen. The "To" column shows the alias name, with the full address on hover.

### Changed
- New screenshots.
- CI and publishing workflows use the current versions of the GitHub actions.

## [1.0.0] - 2026-12-05

First public release.

### Added
- Filing of each message in the folder of its recipient alias, with a copy per alias and per-person visibility on the Mail Shield page.
- Sorting rules on sender, subject or recipient, applicable to messages already in a folder.
- Ignored addresses, left completely untouched.
- Explainable anti-spam and anti-phishing scoring, with Suspect, Spam and Dangerous levels, allow and block lists, and a dry-run mode.
- Link and attachment reputation with URLhaus, VirusTotal and ANY.RUN, with quotas, caching and re-evaluation of pending links.
- Tracking link unwrapping and tracking pixel detection.
- Newsletter detection and unsubscription (RFC 8058 one-click, e-mail, web page). E-mail requests only ever say "unsubscribe" and only go to an address of the authenticated sender domain.
- DMARC and TLS-RPT reports filed in one folder and summarised.
- Quarantine with one-click release, Nextcloud notifications, weekly digest by e-mail and automatic clean-up.
- `occ mailshield:*` commands to run, test, manage aliases, rules, folders and quarantine.
- English and French translations.

[1.0.2]: https://github.com/Association-CyberZerk/zerk_mailshield/releases/tag/v1.0.2
[1.0.1]: https://github.com/Association-CyberZerk/zerk_mailshield/releases/tag/v1.0.1
[1.0.0]: https://github.com/Association-CyberZerk/zerk_mailshield/releases/tag/v1.0.0

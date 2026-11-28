# Contributing

Thanks for your interest in Mail Shield!

## Reporting bugs and ideas

Open an issue with the Nextcloud and Mail Shield versions, your mail provider and, for a wrong verdict, the reasons shown in the message details. Remove any personal data from headers before pasting them.

## Development setup

The app has no build step and no runtime dependency.

```bash
git clone https://github.com/Association-CyberZerk/zerk_mailshield.git
ln -s "$PWD/zerk_mailshield" /path/to/nextcloud/apps/zerk_mailshield
php occ app:enable zerk_mailshield
```

Checks to run before a pull request:

```bash
find lib tests scripts templates appinfo -name '*.php' -exec php -l {} \;
phpunit -c tests/phpunit.xml
php scripts/l10n.php check        # every string translated, no leftovers
for f in js/*.js; do node --check "$f"; done
```

## Code guidelines

- PHP 8.1, `declare(strict_types=1);`, tabs, Nextcloud coding standard.
- Use the public `OCP` API only.
- Comments explain *why*, not *what*.
- New reasons for the spam score need a code in `ReasonCatalog::TEXTS`.

## Translations

Source strings are in English. To add or update a language:

1. `php scripts/l10n.php dump` lists every source string.
2. Edit `l10n/<lang>.json`; plural strings are stored as `_singular_::_plural_`.
3. `php scripts/l10n.php build` generates `l10n/<lang>.js`, then `php scripts/l10n.php check`.

## Releasing

1. Update `<version>` in `appinfo/info.xml` and `CHANGELOG.md`, commit and push.
2. Create a GitHub release with the tag `v<version>`.

The *App Store* workflow then builds and signs the app, attaches the tarball to the release and publishes it on [apps.nextcloud.com](https://apps.nextcloud.com/apps/zerk_mailshield).

## License

By contributing, you agree that your contribution is licensed under the AGPL-3.0-or-later.

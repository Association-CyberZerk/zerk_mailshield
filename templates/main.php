<?php
/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * @var \OCP\IL10N $l
 */
$items = [
	'inbox' => ['✉', $l->t('My mail'), false],
	'quarantine' => ['⛔', $l->t('Quarantine'), false],
	'newsletters' => ['📰', $l->t('Newsletters'), false],
	'check' => ['🔍', $l->t('Check a link'), false],
	'links' => ['🔗', $l->t('Checked links'), true],
	'dmarc' => ['🛡', $l->t('DMARC reports'), true],
];
?>
<div id="app-navigation" class="zms-nav">
	<ul id="zms-menu">
		<?php foreach ($items as $view => [$icon, $label, $adminOnly]): ?>
			<li data-view="<?php p($view); ?>"<?php if ($adminOnly): ?> class="zms-admin-only"<?php endif; ?>>
				<a href="#<?php p($view); ?>"><span class="zms-ico" aria-hidden="true"><?php p($icon); ?></span><?php p($label); ?></a>
			</li>
		<?php endforeach; ?>
	</ul>
	<div id="zms-alias-filter" class="zms-alias-filter"></div>
</div>
<div id="app-content">
	<div id="zms-app" class="zms" aria-live="polite">
		<div class="zms-loading icon-loading"></div>
	</div>
</div>

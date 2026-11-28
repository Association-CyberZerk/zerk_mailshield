/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Mail Shield – administration page.
 */
(function () {
	'use strict'

	const APP = 'zerk_mailshield'
	const t = (text, vars) => OC.L10N.translate(APP, text, vars)

	const RULE_FIELDS = { from: t('Sender'), subject: t('Subject'), to: t('Recipient'), any: t('Anywhere') }
	let data = null

	function esc(value) {
		return String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
	}

	async function api(method, path, body) {
		const options = { method, headers: { requesttoken: OC.requestToken, Accept: 'application/json' }, credentials: 'same-origin' }
		if (body !== undefined) {
			options.headers['Content-Type'] = 'application/json'
			options.body = JSON.stringify(body)
		}
		const res = await fetch(OC.generateUrl('/apps/' + APP + '/api' + path), options)
		const json = await res.json().catch(() => null)
		if (!res.ok) {
			throw new Error((json && json.message) || t('HTTP error {status}', { status: res.status }))
		}
		return json
	}

	function toast(message, type) {
		const show = { error: OCP.Toast.error, success: OCP.Toast.success }[type] || OCP.Toast.info
		show.call(OCP.Toast, message)
	}

	function debounce(fn, ms) {
		let timer
		return (...args) => {
			clearTimeout(timer)
			timer = setTimeout(() => fn(...args), ms)
		}
	}

	// --- form fields -----------------------------------------------------------------------

	const setting = key => data.settings[key]
	const hint = text => text ? `<em>${text}</em>` : ''

	function text(key, label, help = '') {
		return `<p class="zms-field"><label for="zms-${key}">${esc(label)}</label>
			<input type="text" id="zms-${key}" data-key="${key}" value="${esc(setting(key))}">${hint(esc(help))}</p>`
	}

	function number(key, label, help = '', min = 0) {
		return `<p class="zms-field"><label for="zms-${key}">${esc(label)}</label>
			<input type="number" id="zms-${key}" data-key="${key}" data-type="int" value="${esc(setting(key))}" min="${min}">${hint(esc(help))}</p>`
	}

	function secret(key, label, help = '') {
		const stored = !!setting(key)
		return `<p class="zms-field"><label for="zms-${key}">${esc(label)}</label>
			<input type="password" id="zms-${key}" data-key="${key}" data-type="secret" autocomplete="new-password"
				placeholder="${esc(stored ? t('•••••••• (saved, leave empty to keep it)') : '')}">
			${stored ? `<button type="button" class="zms-small-btn" data-clear="${key}">${esc(t('Remove'))}</button>` : ''}
			${hint(help)}</p>`
	}

	function checkbox(key, label, help = '') {
		return `<p class="zms-field zms-check-field">
			<input type="checkbox" class="checkbox" id="zms-${key}" data-key="${key}" data-type="bool" ${setting(key) ? 'checked' : ''}>
			<label for="zms-${key}">${esc(label)}</label>${hint(esc(help))}</p>`
	}

	function select(key, label, options, help = '') {
		return `<p class="zms-field"><label for="zms-${key}">${esc(label)}</label>
			<select id="zms-${key}" data-key="${key}">${Object.entries(options).map(([value, name]) => `<option value="${esc(value)}" ${setting(key) === value ? 'selected' : ''}>${esc(name)}</option>`).join('')}</select>
			${hint(esc(help))}</p>`
	}

	function textarea(key, label, help = '') {
		return `<p class="zms-field"><label for="zms-${key}">${esc(label)}</label>
			<textarea id="zms-${key}" data-key="${key}" rows="4">${esc(setting(key))}</textarea>${hint(esc(help))}</p>`
	}

	function testButton(service, label) {
		return `<p><button type="button" data-test="${service}">${esc(label)}</button><span class="zms-test-result" id="zms-test-${service}"></span></p>`
	}

	// --- aliases and rules tables ----------------------------------------------------------------

	function aliasRow(a) {
		return `<tr>
			<td><input type="email" class="zms-a-alias" value="${esc(a.alias || '')}" placeholder="alice@example.org"></td>
			<td><input type="text" class="zms-a-label" value="${esc(a.label || '')}" placeholder="Alice"></td>
			<td><input type="text" class="zms-a-folder" value="${esc(a.folder || '')}" placeholder="${esc(a.effectiveFolder || t('automatic'))}"></td>
			<td><input type="text" class="zms-a-users" value="${esc((a.userIds || []).join(', '))}" placeholder="${esc(t('Nextcloud user IDs'))}" list="zms-users"></td>
			<td><button type="button" class="icon-delete zms-remove-row" title="${esc(t('Remove'))}"></button></td>
		</tr>`
	}

	function ruleRow(r) {
		return `<tr>
			<td><select class="zms-r-field">${Object.entries(RULE_FIELDS).map(([value, name]) => `<option value="${value}" ${(r.field || 'from') === value ? 'selected' : ''}>${esc(name)}</option>`).join('')}</select></td>
			<td><input type="text" class="zms-r-contains" value="${esc(r.contains || '')}" placeholder="@example.com"></td>
			<td><input type="text" class="zms-r-folder" value="${esc(r.folder || '')}" placeholder="Partners/Example"></td>
			<td><button type="button" class="icon-delete zms-remove-row" title="${esc(t('Remove'))}"></button></td>
		</tr>`
	}

	const splitList = value => value.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean)

	function collectAliases() {
		return [...document.querySelectorAll('#zms-aliases tbody tr')].map(tr => ({
			alias: tr.querySelector('.zms-a-alias').value.trim(),
			label: tr.querySelector('.zms-a-label').value.trim(),
			folder: tr.querySelector('.zms-a-folder').value.trim(),
			userIds: splitList(tr.querySelector('.zms-a-users').value),
		})).filter(a => a.alias)
	}

	function collectRules() {
		return [...document.querySelectorAll('#zms-rules tbody tr')].map(tr => ({
			field: tr.querySelector('.zms-r-field').value,
			contains: tr.querySelector('.zms-r-contains').value.trim(),
			folder: tr.querySelector('.zms-r-folder').value.trim(),
		})).filter(r => r.contains && r.folder)
	}

	function storedRules() {
		try {
			return JSON.parse(setting('sort_rules') || '[]')
		} catch (e) {
			return []
		}
	}

	function collectSettings() {
		const out = {}
		document.querySelectorAll('#zms-form [data-key]').forEach(el => {
			const key = el.dataset.key
			switch (el.dataset.type) {
			case 'bool':
				out[key] = el.checked
				break
			case 'int':
				out[key] = parseInt(el.value, 10) || 0
				break
			case 'secret':
				if (el.value !== '') {
					out[key] = el.value
				}
				break
			default:
				out[key] = el.value
			}
		})
		out.sort_rules = collectRules()
		return out
	}

	// --- page ---------------------------------------------------------------------------------------

	function render() {
		const root = document.getElementById('zms-admin')
		const status = data.state || {}
		const lastRun = status.lastRun || {}
		const people = setting('people_root') || 'People'
		root.innerHTML = `
			<h2>${esc(t('CyberZerk Mail Shield'))}</h2>
			<p class="settings-hint">${esc(t('Protects and sorts a shared mailbox: anti-spam, link and attachment checks, unsubscribe, DMARC reports and filing per alias. Folders and tags are created on the IMAP server, so they appear in Nextcloud Mail.'))}</p>
			<div class="zms-status">
				<strong>${esc(t('Last run:'))}</strong> ${esc(status.lastRunAt ? new Date(status.lastRunAt * 1000).toLocaleString() : t('never'))}
				${lastRun.processed !== undefined ? ' — ' + esc(t('{count} message(s) processed', { count: lastRun.processed })) : ''}
				${status.lastError ? `<div class="zms-banner zms-bad">${esc(t('Error: {error}', { error: status.lastError }))}</div>` : ''}
			</div>

			<form id="zms-form" autocomplete="off">
			<fieldset><legend>${esc(t('Activation'))}</legend>
				${checkbox('processing_enabled', t('Enable automatic processing (background job)'), t('Requires the Nextcloud system cron (every 5 minutes recommended).'))}
				${checkbox('dry_run', t('Dry-run mode'), t('Messages are analysed and shown in Mail Shield, but nothing is moved or tagged. Ideal to tune the thresholds.'))}
				${checkbox('process_existing', t('Also process the messages already in the inbox on the first run'), t('Otherwise only new messages are processed.'))}
			</fieldset>

			<fieldset><legend>${esc(t('Shared mailbox (IMAP)'))}</legend>
				${text('imap_host', t('Server'), t('For example imap.example.com'))}
				${number('imap_port', t('Port'), t('993 for SSL/TLS'))}
				${select('imap_security', t('Encryption'), { ssl: 'SSL/TLS', starttls: 'STARTTLS', none: t('None (not recommended)') })}
				${text('imap_user', t('Mailbox address'), t('Full address of the mailbox receiving all the aliases.'))}
				${secret('imap_password', t('Password'))}
				${checkbox('imap_verify_tls', t('Verify the TLS certificate'))}
				${text('imap_inbox', t('Folder to watch'))}
				${testButton('imap', t('Test the IMAP connection'))}
			</fieldset>

			<fieldset><legend>${esc(t('Aliases and people'))}</legend>
				<p class="settings-hint">${esc(t('Each alias is filed in its own folder, and only the people listed see its messages in Mail Shield (administrators see everything). Empty folder = "{root}/Name".', { root: people }))}</p>
				<table id="zms-aliases" class="zms-table zms-edit">
					<thead><tr><th>${esc(t('Alias'))}</th><th>${esc(t('Name'))}</th><th>${esc(t('IMAP folder'))}</th><th>${esc(t('Nextcloud users'))}</th><th></th></tr></thead>
					<tbody>${(data.aliases || []).map(aliasRow).join('')}</tbody>
				</table>
				<datalist id="zms-users"></datalist>
				<button type="button" id="zms-add-alias" class="icon-add zms-btn-icon">${esc(t('Add an alias'))}</button>
			</fieldset>

			<fieldset><legend>${esc(t('Sorting rules'))}</legend>
				<p class="settings-hint">${esc(t('Applied before the per-alias filing; the first matching rule wins. "Contains" ignores case; for the sender, @example.com targets exactly that domain and its sub-domains. Spam always goes to quarantine.'))}</p>
				<table id="zms-rules" class="zms-table zms-edit">
					<thead><tr><th>${esc(t('If'))}</th><th>${esc(t('contains'))}</th><th>${esc(t('then file in'))}</th><th></th></tr></thead>
					<tbody>${storedRules().map(ruleRow).join('')}</tbody>
				</table>
				<button type="button" id="zms-add-rule" class="icon-add zms-btn-icon">${esc(t('Add a rule'))}</button>
			</fieldset>

			<fieldset><legend>${esc(t('Filing and folders'))}</legend>
				${checkbox('sort_enabled', t('File each message in the folder of its alias'))}
				${text('people_root', t('Parent folder for people'))}
				${checkbox('copy_to_all_recipients', t('Message sent to several aliases: one copy in each folder'))}
				${text('unmatched_folder', t('Folder for messages without a known alias'), t('Empty = leave them in the inbox.'))}
				${textarea('ignored_recipients', t('Ignored addresses'), t('One per line. Messages sent only to these addresses (handled by another tool) are not analysed, tagged, moved or stored.'))}
				${checkbox('tags_enabled', t('Add IMAP tags (Suspect, Spam, Dangerous, Newsletter…) shown in Nextcloud Mail'))}
				${checkbox('dmarc_enabled', t('File DMARC and TLS-RPT reports'))}
				${text('dmarc_folder', t('DMARC reports folder'))}
				${checkbox('dmarc_mark_seen', t('Mark DMARC reports as read'))}
			</fieldset>

			<fieldset><legend>${esc(t('Anti-spam'))}</legend>
				${checkbox('quarantine_enabled', t('Move spam and dangerous messages to quarantine'))}
				${text('quarantine_folder', t('Quarantine folder'))}
				${number('quarantine_retention_days', t('Clean the quarantine after (days)'), t('Older messages go to the Trash, where they can be recovered until it is emptied. 0 = never.'))}
				${number('suspect_threshold', t('"Suspect" threshold'), t('The message stays with its recipient, tagged Suspect.'), 1)}
				${number('spam_threshold', t('"Spam" threshold'), t('Above it, quarantine. A malicious link or an executable always goes to quarantine.'), 2)}
				${textarea('internal_domains', t('Your domains'), t('One per line. A message claiming to come from them without authentication is penalised.'))}
				${textarea('allow_list', t('Trusted senders'), t('Addresses or domains, one per line. Malicious links are still detected.'))}
				${textarea('block_list', t('Blocked senders'), t('Addresses or domains, one per line.'))}
				${textarea('trusted_link_domains', t('Link domains never checked'), t('In addition to major services (google.com, microsoft.com…).'))}
				${text('authserv_id', t('Authentication server ID (optional)'), t('Only trust Authentication-Results headers from this server. Empty = the most recent header.'))}
			</fieldset>

			<fieldset><legend>${esc(t('Notifications'))}</legend>
				${select('notify_quarantine', t('Notify recipients when a message is quarantined'), { dangerous: t('Dangerous messages only'), all: t('Spam and dangerous messages'), off: t('Never') }, t('Nextcloud notification to the people of the alias (to administrators when no alias matches).'))}
				${checkbox('weekly_digest', t('Weekly quarantine digest by e-mail'), t('Sent to each person who has quarantined messages, to spot false positives. Uses the Nextcloud mail server.'))}
			</fieldset>

			<fieldset><legend>VirusTotal</legend>
				${secret('vt_api_key', t('API key'), esc(t('The free public API is limited to 4 requests per minute and 500 per day, and must not be used for commercial purposes. For business use, get a premium licence and raise the limits below.')))}
				${number('vt_rate_per_minute', t('Requests per minute'))}
				${number('vt_daily_quota', t('Requests per day'), t('0 = unlimited'))}
				${checkbox('vt_check_attachments', t('Check attachments by fingerprint'), t('Only the SHA-256 is sent, never the file. One request per attachment; pictures are skipped.'))}
				${number('vt_malicious_threshold', t('Engines needed for "malicious"'), t('Number of antivirus engines that must report a link before it is considered malicious.'), 1)}
				${checkbox('vt_submit_unknown', t('Submit never-seen links to VirusTotal'), t('The link becomes visible to the VirusTotal community. Links carrying tokens (unsubscribe, password reset…) are never submitted.'))}
				${testButton('virustotal', t('Test the VirusTotal key'))}
			</fieldset>

			<fieldset><legend>URLhaus (abuse.ch)</legend>
				<p class="settings-hint">${esc(t('Free database of URLs and files used to spread malware. Checked before VirusTotal to spare its quota.'))}
					<a href="https://auth.abuse.ch/" target="_blank" rel="noopener noreferrer">${esc(t('Get a free Auth-Key'))} ↗</a></p>
				${secret('urlhaus_api_key', 'Auth-Key')}
				${testButton('urlhaus', t('Test the URLhaus key'))}
			</fieldset>

			<fieldset><legend>ANY.RUN</legend>
				${secret('anyrun_api_key', t('API key'), esc(t('The ANY.RUN API requires a paid plan; Threat Intelligence Lookup has its own licence.')))}
				${select('anyrun_mode', t('Usage'), {
		off: t('Disabled'),
		manual: t('On demand ("Detonate in ANY.RUN" button)'),
		lookup: t('Automatic reputation lookup and on demand'),
		auto: t('Reputation and automatic sandbox for doubtful links'),
	})}
				${select('anyrun_privacy', t('Sandbox analysis visibility'), { bylink: t('By link'), owner: t('Me only'), byteam: t('My team'), public: t('Public') })}
				${number('anyrun_daily_quota', t('Sandbox analyses per day'))}
				${number('anyrun_timeout', t('Sandbox analysis duration (s)'), '', 10)}
				${testButton('anyrun', t('Test the ANY.RUN key'))}
			</fieldset>

			<fieldset><legend>${esc(t('Unsubscribe by e-mail (SMTP)'))}</legend>
				<p class="settings-hint">${esc(t('Used when a newsletter only offers unsubscription by e-mail.'))}</p>
				${text('smtp_host', t('SMTP server'), t('For example smtp.example.com'))}
				${number('smtp_port', t('Port'), t('465 for SSL/TLS, 587 for STARTTLS'))}
				${select('smtp_security', t('Encryption'), { ssl: 'SSL/TLS', starttls: 'STARTTLS', none: t('None') })}
				${text('smtp_user', t('Username'), t('Empty = same as the IMAP mailbox.'))}
				${secret('smtp_password', t('Password'), esc(t('Empty = same as the IMAP mailbox.')))}
				${checkbox('smtp_from_alias', t('Send from the recipient alias'), t('Only if your provider allows sending with that alias.'))}
				${testButton('smtp', t('Test SMTP'))}
			</fieldset>

			<fieldset><legend>${esc(t('Processing'))}</legend>
				${number('poll_interval', t('Check interval (s)'), t('At least 60. Limited by how often the Nextcloud cron runs.'), 60)}
				${number('batch_size', t('Messages per run'), '', 1)}
				${number('max_run_seconds', t('Maximum duration of a run (s)'), t('The rest is processed on the next run.'), 10)}
				${number('max_urls_per_message', t('Links checked per message'), t('The most suspicious first; every domain is checked.'), 1)}
				${number('retention_days', t('History retention (days)'), t('The messages themselves stay on the IMAP server.'))}
			</fieldset>

			<div class="zms-actions">
				<button type="submit" class="primary">${esc(t('Save'))}</button>
				<button type="button" id="zms-run-dry">${esc(t('Run a dry run now'))}</button>
				<button type="button" id="zms-run">${esc(t('Process now'))}</button>
			</div>
			<pre id="zms-run-log" class="zms-log" hidden></pre>
			</form>`
		bind(root)
	}

	function bind(root) {
		root.querySelector('#zms-form').addEventListener('submit', async e => {
			e.preventDefault()
			await save()
		})
		root.querySelector('#zms-add-alias').addEventListener('click', () => {
			root.querySelector('#zms-aliases tbody').insertAdjacentHTML('beforeend', aliasRow({}))
		})
		root.querySelector('#zms-add-rule').addEventListener('click', () => {
			root.querySelector('#zms-rules tbody').insertAdjacentHTML('beforeend', ruleRow({}))
		})
		root.addEventListener('click', e => {
			if (e.target.classList.contains('zms-remove-row')) {
				e.target.closest('tr').remove()
			}
		})
		root.querySelector('#zms-aliases').addEventListener('input', debounce(async e => {
			if (!e.target.classList.contains('zms-a-users')) {
				return
			}
			const term = e.target.value.split(/[\s,;]+/).pop()
			if (term.length < 2) {
				return
			}
			try {
				const users = await api('GET', '/admin/users?search=' + encodeURIComponent(term))
				document.getElementById('zms-users').innerHTML = users.map(u => `<option value="${esc(u.id)}">${esc(u.name)}</option>`).join('')
			} catch (err) {
				// suggestions are optional
			}
		}, 250))
		root.querySelectorAll('[data-clear]').forEach(b => b.addEventListener('click', () => {
			const input = root.querySelector(`[data-key="${b.dataset.clear}"]`)
			input.value = '__delete__'
			input.placeholder = t('will be removed when saving')
			b.remove()
		}))
		root.querySelectorAll('[data-test]').forEach(b => b.addEventListener('click', () => test(b)))
		root.querySelector('#zms-run-dry').addEventListener('click', () => run(true))
		root.querySelector('#zms-run').addEventListener('click', () => {
			if (window.confirm(t('Process the new messages now (they will be moved to their folders)?'))) {
				run(false)
			}
		})
	}

	async function test(button) {
		const out = document.getElementById('zms-test-' + button.dataset.test)
		button.disabled = true
		out.className = 'zms-test-result'
		out.textContent = ' ' + t('Saving, then testing…')
		try {
			await save(true)
			const r = await api('POST', '/admin/test/' + button.dataset.test)
			out.className = 'zms-test-result ' + (r.ok ? 'zms-ok-text' : 'zms-bad-text')
			out.textContent = ' ' + (r.ok ? '✔ ' : '✘ ') + r.message
		} catch (err) {
			out.className = 'zms-test-result zms-bad-text'
			out.textContent = ' ✘ ' + err.message
		} finally {
			button.disabled = false
		}
	}

	async function run(dryRun) {
		const log = document.getElementById('zms-run-log')
		log.hidden = false
		log.textContent = t('Processing…')
		try {
			await save(true)
			const r = await api('POST', '/admin/run', { dryRun })
			log.textContent = (r.log || []).join('\n') + '\n\n' + JSON.stringify(r.summary, null, 2)
		} catch (err) {
			log.textContent = t('Error: {error}', { error: err.message })
		}
	}

	async function save(silent = false) {
		try {
			data = await api('PUT', '/admin/settings', { settings: collectSettings(), aliases: collectAliases() })
			if (!silent) {
				toast(t('Settings saved'), 'success')
				render()
			}
		} catch (e) {
			toast(e.message, 'error')
			throw e
		}
	}

	document.addEventListener('DOMContentLoaded', async () => {
		try {
			data = await api('GET', '/admin/settings')
			render()
		} catch (e) {
			document.getElementById('zms-admin').innerHTML = `<h2>${esc(t('CyberZerk Mail Shield'))}</h2><div class="zms-banner zms-bad">${esc(e.message)}</div>`
		}
	})
})()

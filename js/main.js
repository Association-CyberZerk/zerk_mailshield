/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Mail Shield – user page. Plain JavaScript, no build step.
 */
(function () {
	'use strict'

	const APP = 'zerk_mailshield'
	const t = (text, vars) => OC.L10N.translate(APP, text, vars)
	const n = (singular, plural, count, vars) => OC.L10N.translatePlural(APP, singular, plural, count, vars)

	const state = loadState()
	const ui = { view: 'inbox', alias: '', verdict: '', search: '', offset: 0, limit: 50 }

	const VERDICTS = {
		clean: { label: t('Clean'), cls: 'ok' },
		suspect: { label: t('Suspect'), cls: 'warn' },
		spam: { label: t('Spam'), cls: 'bad' },
		dangerous: { label: t('Dangerous'), cls: 'danger' },
	}
	const LINK_VERDICTS = {
		malicious: { label: t('Malicious'), cls: 'danger' },
		suspicious: { label: t('Suspicious'), cls: 'warn' },
		clean: { label: t('Clean'), cls: 'ok' },
		unknown: { label: t('Unknown'), cls: 'muted' },
		pending: { label: t('Checking'), cls: 'info' },
		skipped: { label: t('Not checked'), cls: 'muted' },
	}
	const UNSUB_METHODS = {
		'one-click': t('One click'),
		mailto: t('By e-mail'),
		link: t('Web page'),
	}
	const ANYRUN_MODES = {
		off: t('disabled'),
		manual: t('on demand'),
		lookup: t('reputation'),
		auto: t('automatic'),
	}

	// ------------------------------------------------------------------ helpers

	function loadState() {
		try {
			return OCP.InitialState.loadState(APP, 'state')
		} catch (e) {
			return {}
		}
	}

	function esc(value) {
		return String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
	}

	async function api(method, path, body) {
		const options = {
			method,
			headers: { requesttoken: OC.requestToken, Accept: 'application/json' },
			credentials: 'same-origin',
		}
		if (body !== undefined) {
			options.headers['Content-Type'] = 'application/json'
			options.body = JSON.stringify(body)
		}
		const res = await fetch(OC.generateUrl('/apps/' + APP + '/api' + path), options)
		const data = await res.json().catch(() => null)
		if (!res.ok) {
			throw new Error((data && data.message) || t('HTTP error {status}', { status: res.status }))
		}
		return data
	}

	function query(params) {
		const search = new URLSearchParams()
		for (const [key, value] of Object.entries(params)) {
			if (value !== '' && value !== null && value !== undefined && value !== false) {
				search.set(key, value === true ? '1' : value)
			}
		}
		const str = search.toString()
		return str ? '?' + str : ''
	}

	function toast(message, type) {
		const show = { error: OCP.Toast.error, success: OCP.Toast.success }[type] || OCP.Toast.info
		show.call(OCP.Toast, message)
	}

	function shortDate(ts) {
		if (!ts) {
			return '—'
		}
		const d = new Date(ts * 1000)
		const now = new Date()
		if (d.toDateString() === now.toDateString()) {
			return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
		}
		return d.toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: d.getFullYear() === now.getFullYear() ? undefined : 'numeric' })
	}

	const longDate = ts => new Date(ts * 1000).toLocaleString()

	function badge(verdict, map = VERDICTS) {
		const v = map[verdict] || { label: verdict || '?', cls: 'muted' }
		return `<span class="zms-badge zms-${v.cls}">${esc(v.label)}</span>`
	}

	function sender(m) {
		if (m.fromName) {
			return `<strong>${esc(m.fromName)}</strong> <span class="zms-muted">${esc(m.fromEmail)}</span>`
		}
		return `<strong>${esc(m.fromEmail || t('(unknown)'))}</strong>`
	}

	function card(label, value, cls) {
		return `<div class="zms-card zms-${cls}"><div class="zms-card-value">${esc(value)}</div><div class="zms-card-label">${esc(label)}</div></div>`
	}

	const errorBanner = e => `<div class="zms-banner zms-bad">${esc(e.message)}</div>`
	const root = () => document.getElementById('zms-app')

	// ------------------------------------------------------------------ navigation

	function setupNavigation() {
		document.querySelectorAll('#zms-menu li').forEach(li => {
			if (li.classList.contains('zms-admin-only') && !state.isAdmin) {
				li.remove()
				return
			}
			li.addEventListener('click', e => {
				e.preventDefault()
				show(li.dataset.view)
			})
		})

		const aliases = state.aliases || []
		const holder = document.getElementById('zms-alias-filter')
		if (aliases.length > 1) {
			holder.innerHTML = `<label for="zms-alias">${esc(t('Address'))}</label>
				<select id="zms-alias"><option value="">${esc(state.isAdmin ? t('All addresses') : t('All my addresses'))}</option>
				${aliases.map(a => `<option value="${esc(a)}">${esc(a)}</option>`).join('')}</select>`
			holder.querySelector('select').addEventListener('change', e => {
				ui.alias = e.target.value
				ui.offset = 0
				show(ui.view)
			})
		} else if (aliases.length === 1) {
			holder.innerHTML = `<p class="zms-muted">${esc(t('Your mail sent to'))}<br><strong>${esc(aliases[0])}</strong></p>`
		} else if (!state.isAdmin) {
			holder.innerHTML = `<p class="zms-muted">${esc(t('No address is assigned to you yet. Ask an administrator to link you to an alias.'))}</p>`
		}
		window.addEventListener('hashchange', () => show(location.hash.slice(1) || 'inbox', true))
	}

	function show(view, fromHash) {
		ui.view = view
		if (!fromHash) {
			history.replaceState(null, '', '#' + view)
		}
		document.querySelectorAll('#zms-menu li').forEach(li => li.classList.toggle('active', li.dataset.view === view))
		const views = { inbox: renderInbox, quarantine: renderQuarantine, newsletters: renderNewsletters, check: renderCheck, links: renderLinks, dmarc: renderDmarc }
		;(views[view] || renderInbox)()
	}

	// ------------------------------------------------------------------ overview

	async function renderOverview(container) {
		try {
			const o = await api('GET', '/overview')
			const week = o.week || {}
			const banners = []
			if (!o.enabled) {
				banners.push(`<div class="zms-banner zms-warn">${esc(t('Automatic processing is disabled: new messages are not analysed.'))}</div>`)
			} else if (o.dryRun) {
				banners.push(`<div class="zms-banner zms-info">${esc(t('Dry-run mode: messages are analysed but nothing is moved in the mailbox.'))}</div>`)
			}
			if (o.lastError) {
				banners.push(`<div class="zms-banner zms-bad">${esc(t('Last error: {error}', { error: o.lastError }))}</div>`)
			}
			const services = [
				o.virustotal.enabled
					? (o.virustotal.remaining !== null ? t('VirusTotal active ({count} requests left today)', { count: o.virustotal.remaining }) : t('VirusTotal active'))
					: t('VirusTotal not configured'),
				o.urlhaus.enabled ? t('URLhaus active') : null,
				t('ANY.RUN: {mode}', { mode: ANYRUN_MODES[o.anyrun.mode] || o.anyrun.mode }),
			].filter(Boolean)
			container.innerHTML = banners.join('') + `
				<div class="zms-cards">
					${card(t('Clean'), week.clean || 0, 'ok')}
					${card(t('Suspect'), week.suspect || 0, 'warn')}
					${card(t('Spam'), week.spam || 0, 'bad')}
					${card(t('Dangerous'), week.dangerous || 0, 'danger')}
				</div>
				<p class="zms-muted zms-small">${esc(t('Last 7 days'))} · ${esc(o.lastRunAt ? t('last check {date}', { date: longDate(o.lastRunAt) }) : t('never checked yet'))} · ${esc(services.join(' · '))}</p>`
		} catch (e) {
			container.innerHTML = errorBanner(e)
		}
	}

	// ------------------------------------------------------------------ message lists

	function renderInbox() {
		renderMessageList({
			title: t('My mail'),
			intro: t('Messages received on your addresses and analysed by Mail Shield. They are also filed in your folder in Nextcloud Mail.'),
			verdicts: ['', 'clean', 'suspect'],
			defaultVerdict: 'clean,suspect',
			overview: true,
		})
	}

	function renderQuarantine() {
		renderMessageList({
			title: t('Quarantine'),
			intro: t('Spam and dangerous messages, moved to the "{folder}" folder. Nothing is deleted: release a message if it is a mistake.', { folder: (state.folders || {}).quarantine || 'Quarantine' }),
			verdicts: ['', 'spam', 'dangerous'],
			defaultVerdict: 'spam,dangerous',
		})
	}

	function renderMessageList(cfg) {
		root().innerHTML = `
			<div class="zms-header"><h2>${esc(cfg.title)}</h2><p class="zms-muted">${esc(cfg.intro)}</p></div>
			${cfg.overview ? '<div id="zms-overview"></div>' : ''}
			<div class="zms-toolbar">
				<input type="search" id="zms-search" placeholder="${esc(t('Search subject or sender…'))}" value="${esc(ui.search)}">
				<select id="zms-verdict">
					${cfg.verdicts.map(v => `<option value="${v}">${esc(v === '' ? t('All') : VERDICTS[v].label)}</option>`).join('')}
				</select>
				<button id="zms-refresh" class="icon-history" title="${esc(t('Refresh'))}"></button>
			</div>
			<div id="zms-list"><div class="icon-loading zms-loading"></div></div>
			<div id="zms-detail" class="zms-detail" hidden></div>`
		if (cfg.overview) {
			renderOverview(document.getElementById('zms-overview'))
		}
		const verdictSelect = document.getElementById('zms-verdict')
		verdictSelect.value = cfg.verdicts.includes(ui.verdict) ? ui.verdict : ''
		const load = () => loadMessages(verdictSelect.value || cfg.defaultVerdict)
		verdictSelect.addEventListener('change', () => {
			ui.verdict = verdictSelect.value
			ui.offset = 0
			load()
		})
		let timer
		document.getElementById('zms-search').addEventListener('input', e => {
			clearTimeout(timer)
			timer = setTimeout(() => {
				ui.search = e.target.value
				ui.offset = 0
				load()
			}, 300)
		})
		document.getElementById('zms-refresh').addEventListener('click', load)
		load()
	}

	async function loadMessages(verdict) {
		const list = document.getElementById('zms-list')
		try {
			const data = await api('GET', '/messages' + query({ verdict, search: ui.search, alias: ui.alias, limit: ui.limit, offset: ui.offset }))
			if (!data.items.length) {
				list.innerHTML = `<div class="zms-empty">${esc(t('No message to show.'))}</div>`
				return
			}
			list.innerHTML = `
				<table class="zms-table zms-messages">
					<thead><tr><th>${esc(t('Date'))}</th><th>${esc(t('From'))}</th><th>${esc(t('Subject'))}</th><th>${esc(t('To'))}</th><th>${esc(t('Verdict'))}</th><th>${esc(t('Links'))}</th><th></th></tr></thead>
					<tbody>${data.items.map(messageRow).join('')}</tbody>
				</table>
				${pager(data.total)}`
			list.querySelectorAll('tr[data-id]').forEach(tr => tr.addEventListener('click', e => {
				if (!e.target.closest('button')) {
					openDetail(+tr.dataset.id)
				}
			}))
			list.querySelectorAll('button[data-unsub]').forEach(b => b.addEventListener('click', () => unsubscribe(+b.dataset.unsub, b)))
			bindPager(list, () => loadMessages(verdict))
		} catch (e) {
			list.innerHTML = errorBanner(e)
		}
	}

	function messageRow(m) {
		const links = m.linksTotal
			? `${m.linksBad ? `<span class="zms-badge zms-danger">${esc(n('{count} risky', '{count} risky', m.linksBad, { count: m.linksBad }))}</span>` : ''} ${badge(m.linksWorst, LINK_VERDICTS)} <span class="zms-muted">${esc(m.linksTotal)}</span>`
			: '<span class="zms-muted">—</span>'
		const canUnsubscribe = m.isNewsletter && m.unsub && m.unsub.method && !['spam', 'dangerous'].includes(m.verdict)
		const trackers = (m.trackers || []).map(tr => tr.host).join(', ')
		return `<tr data-id="${m.id}" class="zms-row-${esc(m.verdict)}">
			<td class="zms-nowrap">${esc(shortDate(m.sentAt))}</td>
			<td class="zms-from">${sender(m)}</td>
			<td class="zms-subject">
				${m.isNewsletter ? `<span class="zms-tag">${esc(t('Newsletter'))}</span> ` : ''}
				${trackers ? `<span class="zms-tag zms-tag-spy" title="${esc(t('Tracking pixel: {hosts}', { hosts: trackers }))}">👁 ${esc(t('Tracking pixel'))}</span> ` : ''}
				${esc(m.subject || t('(no subject)'))}
				${m.reasons.length && m.verdict !== 'clean' ? `<div class="zms-reason">${esc(m.reasons[0].label)}</div>` : ''}
			</td>
			<td class="zms-small zms-rcpt">${(m.recipients || []).map(r => `<div title="${esc(r)}">${esc(r.split('@')[0])}@</div>`).join('') || '—'}</td>
			<td>${badge(m.verdict)}
				${m.scanPending ? `<span class="zms-badge zms-info" title="${esc(t('Links are still being checked'))}">…</span>` : ''}
				${m.overridden ? `<span class="zms-muted" title="${esc(t('Decided by a person'))}">✋</span>` : ''}</td>
			<td class="zms-nowrap">${links}</td>
			<td>${canUnsubscribe ? `<button class="zms-unsub" data-unsub="${m.id}" title="${esc(UNSUB_METHODS[m.unsub.method] || '')}">${esc(t('Unsubscribe'))}</button>` : ''}</td>
		</tr>`
	}

	function pager(total) {
		if (total <= ui.limit) {
			return ''
		}
		const page = Math.floor(ui.offset / ui.limit) + 1
		const pages = Math.ceil(total / ui.limit)
		return `<div class="zms-pager">
			<button data-page="-1" ${page <= 1 ? 'disabled' : ''}>‹ ${esc(t('Previous'))}</button>
			<span>${esc(t('Page {page} of {pages}', { page, pages }))} · ${esc(n('{count} message', '{count} messages', total, { count: total }))}</span>
			<button data-page="1" ${page >= pages ? 'disabled' : ''}>${esc(t('Next'))} ›</button></div>`
	}

	function bindPager(container, reload) {
		container.querySelectorAll('.zms-pager button').forEach(b => b.addEventListener('click', () => {
			ui.offset = Math.max(0, ui.offset + (+b.dataset.page) * ui.limit)
			reload()
		}))
	}

	// ------------------------------------------------------------------ detail panel

	async function openDetail(id) {
		const panel = document.getElementById('zms-detail')
		panel.hidden = false
		panel.innerHTML = '<div class="icon-loading zms-loading"></div>'
		const close = `<button class="zms-close icon-close" title="${esc(t('Close'))}"></button>`
		try {
			const m = await api('GET', '/messages/' + id)
			panel.innerHTML = close + detailHtml(m)
			panel.querySelectorAll('[data-action]').forEach(b => b.addEventListener('click', () => runAction(m, b.dataset.action, b)))
			panel.querySelectorAll('[data-sandbox]').forEach(b => b.addEventListener('click', () => sandbox(b.dataset.sandbox, b)))
		} catch (e) {
			panel.innerHTML = close + errorBanner(e)
		}
		panel.querySelector('.zms-close').addEventListener('click', () => { panel.hidden = true })
	}

	function detailHtml(m) {
		const auth = m.auth || {}
		const authBadge = v => v ? `<span class="zms-badge zms-${v === 'pass' ? 'ok' : (v === 'none' ? 'muted' : 'bad')}">${esc(v)}</span>` : '<span class="zms-muted">—</span>'
		const reasons = (m.reasons || []).map(r => `<li><span class="zms-points ${r.points > 0 ? 'zms-plus' : 'zms-minus'}">${r.points > 0 ? '+' : ''}${esc(r.points)}</span> ${esc(r.label)}</li>`).join('')
		const quarantined = ['spam', 'dangerous'].includes(m.verdict)
		const links = (m.links || []).map(linkItem).join('')
		const attachments = (m.attachments || []).map(attachmentItem).join('')
		const trackers = (m.trackers || []).map(tr => `<li><strong>${esc(tr.host)}</strong><div class="zms-link-url zms-small"><code>${esc(tr.url)}</code></div></li>`).join('')
		const hiddenLinks = m.linksTotal - (m.links || []).length

		return `
			<h3>${esc(m.subject || t('(no subject)'))}</h3>
			<p>${sender(m)}<br><span class="zms-muted">${esc(t('To {recipients} · {date} · folder "{folder}"', { recipients: (m.recipients || []).join(', ') || '—', date: longDate(m.sentAt), folder: m.folder }))}</span></p>
			<p>${badge(m.verdict)} <span class="zms-muted">${esc(t('score {score}', { score: m.score }))}</span>
				${m.scanPending ? `<span class="zms-badge zms-info">${esc(t('links still being checked'))}</span>` : ''}</p>
			${m.isNewsletter && m.unsub ? unsubscribeBox(m) : ''}
			<h4>${esc(t('Why this verdict'))}</h4>
			${reasons ? `<ul class="zms-reasons">${reasons}</ul>` : `<p class="zms-muted">${esc(t('Nothing suspicious found.'))}</p>`}
			<h4>${esc(t('Sender authentication'))}</h4>
			<table class="zms-auth"><tr><th>SPF</th><td>${authBadge(auth.spf)}</td><th>DKIM</th><td>${authBadge(auth.dkim)}</td><th>DMARC</th><td>${authBadge(auth.dmarc)}</td></tr></table>
			<h4>${esc(t('Links ({count})', { count: m.linksTotal }))}</h4>
			${links ? `<ul class="zms-links">${links}</ul>` : `<p class="zms-muted">${esc(t('No link.'))}</p>`}
			${hiddenLinks > 0 ? `<p class="zms-muted zms-small">${esc(n('{count} more link not shown.', '{count} more links not shown.', hiddenLinks, { count: hiddenLinks }))}</p>` : ''}
			${attachments ? `<h4>${esc(t('Attachments'))}</h4><ul class="zms-atts">${attachments}</ul>` : ''}
			${trackers ? `<h4>👁 ${esc(t('Tracking pixels ({count})', { count: m.trackers.length }))}</h4>
				<p class="zms-small zms-muted">${esc(t('Invisible images that tell the sender when and where the message is opened. Nextcloud Mail blocks images by default: as long as you do not click "Show images", the sender learns nothing.'))}</p>
				<ul class="zms-atts">${trackers}</ul>` : ''}
			<div class="zms-actions">
				${quarantined
		? `<button class="primary" data-action="release">${esc(t('Not spam: release'))}</button>${state.isAdmin ? `<button data-action="release-trust">${esc(t('Release and trust the sender'))}</button>` : ''}`
		: `<button data-action="quarantine">${esc(t('Move to quarantine'))}</button>${state.isAdmin ? `<button data-action="quarantine-block">${esc(t('Quarantine and block the sender'))}</button>` : ''}`}
				<button data-action="rescan">${esc(t('Analyse again'))}</button>
			</div>`
	}

	function linkItem(l) {
		return `<li class="zms-link">
			${badge(l.verdict, LINK_VERDICTS)}
			<span class="zms-link-host">${esc(l.host)}</span>
			${l.mismatch ? `<span class="zms-badge zms-bad" title="${esc(t('The link text shows another site'))}">${esc(t('shows {host}', { host: l.mismatch }))}</span>` : ''}
			${l.unsubscribe ? `<span class="zms-tag">${esc(t('unsubscribe'))}</span>` : ''}
			${l.target ? `<span class="zms-tag" title="${esc(t('Tracking link: the real destination is checked'))}">→ ${esc(l.target)}</span>` : ''}
			<div class="zms-link-url zms-small">${l.text ? esc('“' + l.text + '” → ') : ''}<code>${esc(l.url)}</code></div>
			${state.anyrun !== 'off' && !l.unsubscribe ? `<button class="zms-small-btn" data-sandbox="${esc(l.url)}">${esc(t('Detonate in ANY.RUN'))}</button>` : ''}
		</li>`
	}

	function attachmentItem(a) {
		return `<li>${a.verdict ? badge(a.verdict, LINK_VERDICTS) + ' ' : ''}${esc(a.name || t('(unnamed)'))} <span class="zms-muted">${esc(a.type)}</span>
			${a.sha256 ? `<div class="zms-small zms-muted">SHA-256 <code>${esc(a.sha256.slice(0, 16))}…</code>
				<a href="https://www.virustotal.com/gui/file/${esc(a.sha256)}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a></div>` : ''}</li>`
	}

	function unsubscribeBox(m) {
		const done = m.unsubscription
		if (done && ['done', 'sent'].includes(done.status)) {
			return `<div class="zms-unsub-box zms-ok">✔ ${esc(t('Unsubscribed on {date}', { date: new Date(done.createdAt * 1000).toLocaleDateString() }))} — ${esc(done.detail || '')}</div>`
		}
		if (['spam', 'dangerous'].includes(m.verdict)) {
			return `<div class="zms-unsub-box zms-warn">${esc(t('This message has an unsubscribe link, but it is spam: do not click it, that would confirm your address.'))}</div>`
		}
		const method = m.unsub.method
		return `<div class="zms-unsub-box">
			<div><strong>${esc(t('Newsletter'))}</strong> — ${esc(method ? t('unsubscribe: {method}', { method: UNSUB_METHODS[method] }) : t('no unsubscribe option'))}
			${method === 'one-click' ? `<span class="zms-muted">${esc(t('(RFC 8058 standard, nothing to click on the sender\'s site)'))}</span>` : ''}</div>
			${done && done.status === 'manual' ? `<div class="zms-muted">${esc(t('Unsubscribe page opened.'))} <button data-action="unsub-confirm" class="zms-small-btn">${esc(t('I am done'))}</button></div>` : ''}
			${method ? `<button class="primary" data-action="unsubscribe">${esc(t('Unsubscribe'))}</button>` : ''}
		</div>`
	}

	async function runAction(m, name, button) {
		button.disabled = true
		try {
			switch (name) {
			case 'unsubscribe':
				await unsubscribe(m.id, button)
				break
			case 'unsub-confirm':
				await api('POST', `/messages/${m.id}/unsubscribe/confirm`)
				toast(t('Unsubscription recorded'), 'success')
				break
			case 'release':
			case 'release-trust':
				await api('POST', `/messages/${m.id}/release`, { trust: name === 'release-trust' })
				toast(t('Message released and filed for its recipient'), 'success')
				break
			case 'quarantine':
			case 'quarantine-block':
				await api('POST', `/messages/${m.id}/quarantine`, { block: name === 'quarantine-block' })
				toast(t('Message moved to quarantine'), 'success')
				break
			case 'rescan':
				await api('POST', `/messages/${m.id}/rescan`)
				toast(t('Analysis done'), 'success')
				break
			}
			openDetail(m.id)
			document.getElementById('zms-refresh')?.click()
		} catch (e) {
			toast(e.message, 'error')
		} finally {
			button.disabled = false
		}
	}

	async function unsubscribe(id, button) {
		if (!window.confirm(t('Unsubscribe from this mailing list?'))) {
			return
		}
		button.disabled = true
		try {
			const r = await api('POST', `/messages/${id}/unsubscribe`)
			if (r.status === 'manual' && /^https?:\/\//i.test(r.url || '')) {
				toast(r.detail)
				window.open(r.url, '_blank', 'noopener,noreferrer')
			} else if (r.status === 'failed') {
				toast(r.detail, 'error')
			} else {
				toast(r.detail, 'success')
				button.textContent = t('Unsubscribed')
				return
			}
		} catch (e) {
			toast(e.message, 'error')
		}
		button.disabled = false
	}

	async function sandbox(link, button) {
		button.disabled = true
		button.textContent = t('Sending…')
		try {
			const scan = await api('POST', '/links/check', { url: link, sandbox: true })
			button.outerHTML = scan.anyrun.link
				? `<a class="zms-small-btn" href="${esc(scan.anyrun.link)}" target="_blank" rel="noopener noreferrer">${esc(t('Open the ANY.RUN analysis'))} ↗</a>`
				: `<span class="zms-muted">${esc(t('Analysis started'))}</span>`
		} catch (e) {
			toast(e.message, 'error')
			button.disabled = false
			button.textContent = t('Detonate in ANY.RUN')
		}
	}

	// ------------------------------------------------------------------ newsletters

	async function renderNewsletters() {
		root().innerHTML = `<div class="zms-header"><h2>${esc(t('Newsletters'))}</h2>
			<p class="zms-muted">${esc(t('Mailing lists found on your addresses. One-click unsubscription is done by the server, without opening the sender\'s site.'))}</p></div>
			<div id="zms-list"><div class="icon-loading zms-loading"></div></div>`
		const list = document.getElementById('zms-list')
		try {
			const groups = await api('GET', '/newsletters')
			if (!groups.length) {
				list.innerHTML = `<div class="zms-empty">${esc(t('No newsletter found yet.'))}</div>`
				return
			}
			list.innerHTML = `<table class="zms-table">
				<thead><tr><th>${esc(t('Sender'))}</th><th>${esc(t('To'))}</th><th>${esc(t('Messages'))}</th><th>${esc(t('Latest'))}</th><th>${esc(t('Method'))}</th><th></th></tr></thead>
				<tbody>${groups.map(newsletterRow).join('')}</tbody></table>`
			list.querySelectorAll('button[data-unsub]').forEach(b => b.addEventListener('click', () => unsubscribe(+b.dataset.unsub, b)))
		} catch (e) {
			list.innerHTML = errorBanner(e)
		}
	}

	function newsletterRow(g) {
		const done = (g.unsubscriptions || []).find(u => ['done', 'sent'].includes(u.status))
		let action = ''
		if (done) {
			action = `<span class="zms-badge zms-ok" title="${esc(done.detail || '')}">${esc(t('Unsubscribed'))}</span>`
		} else if (['spam', 'dangerous'].includes(g.verdict)) {
			action = `<span class="zms-badge zms-bad">${esc(t('Spam'))}</span>`
		} else if (g.method) {
			action = `<button class="zms-unsub" data-unsub="${g.lastId}">${esc(t('Unsubscribe'))}</button>`
		}
		return `<tr>
			<td>${sender(g)}<div class="zms-small zms-muted">${esc(g.subject || '')}</div></td>
			<td class="zms-small">${esc((g.recipients || []).join(', '))}</td>
			<td>${esc(g.count)}</td>
			<td class="zms-nowrap">${esc(shortDate(g.lastAt))}</td>
			<td>${esc(UNSUB_METHODS[g.method] || '—')}</td>
			<td>${action}</td>
		</tr>`
	}

	// ------------------------------------------------------------------ link checker

	function renderCheck() {
		const sandboxAvailable = state.anyrun !== 'off'
		root().innerHTML = `<div class="zms-header"><h2>${esc(t('Check a link'))}</h2>
			<p class="zms-muted">${esc(t('Paste a link you received (e-mail, text message, chat…) to check its reputation without opening it.'))}</p></div>
			<form id="zms-check-form" class="zms-check">
				<input type="url" id="zms-check-url" required placeholder="https://…">
				${sandboxAvailable ? `<label><input type="checkbox" id="zms-check-sandbox"> ${esc(t('Also open it in the ANY.RUN sandbox'))}</label>` : ''}
				<button class="primary" type="submit">${esc(t('Check'))}</button>
			</form>
			<p class="zms-muted zms-small">${esc(t('Links are sent to the reputation services. Do not paste links containing personal information (password reset, login link…).'))}</p>
			<div id="zms-check-result"></div>`
		const out = document.getElementById('zms-check-result')
		if (!state.virustotal && !state.urlhaus && !sandboxAvailable) {
			out.innerHTML = `<div class="zms-banner zms-warn">${esc(t('No reputation service is configured.'))}</div>`
		}
		document.getElementById('zms-check-form').addEventListener('submit', async e => {
			e.preventDefault()
			out.innerHTML = '<div class="icon-loading zms-loading"></div>'
			try {
				const scan = await api('POST', '/links/check', {
					url: document.getElementById('zms-check-url').value,
					sandbox: !!document.getElementById('zms-check-sandbox')?.checked,
				})
				out.innerHTML = scanCard(scan)
			} catch (err) {
				out.innerHTML = errorBanner(err)
			}
		})
	}

	function scanCard(s) {
		const none = '<span class="zms-muted">—</span>'
		return `<div class="zms-scan">
			<p>${badge(s.verdict, LINK_VERDICTS)} <code>${esc(s.value)}</code></p>
			<ul>
				<li>VirusTotal: ${s.vt.verdict ? badge(s.vt.verdict, LINK_VERDICTS) + ' ' + esc(t('{malicious}/{engines} engines', { malicious: s.vt.malicious, engines: s.vt.engines })) : none}
					${s.vt.pending ? `<span class="zms-badge zms-info">${esc(t('analysis running, come back in a minute'))}</span>` : ''}
					${s.vt.link ? `<a href="${esc(s.vt.link)}" target="_blank" rel="noopener noreferrer">${esc(t('report'))} ↗</a>` : ''}</li>
				<li>URLhaus: ${s.urlhaus.verdict ? badge(s.urlhaus.verdict, LINK_VERDICTS) : none}</li>
				<li>ANY.RUN: ${s.anyrun.verdict ? badge(s.anyrun.verdict, LINK_VERDICTS) : none}
					${s.anyrun.pending ? `<span class="zms-badge zms-info">${esc(t('sandbox running'))}</span>` : ''}
					${s.anyrun.link ? `<a href="${esc(s.anyrun.link)}" target="_blank" rel="noopener noreferrer">${esc(t('open'))} ↗</a>` : ''}</li>
			</ul>
			${s.detail ? `<p class="zms-muted zms-small">${esc(s.detail)}</p>` : ''}
		</div>`
	}

	// ------------------------------------------------------------------ administrator views

	function renderLinks() {
		root().innerHTML = `<div class="zms-header"><h2>${esc(t('Checked links'))}</h2><p class="zms-muted">${esc(t('Cache of the reputation checks (domains, links and files).'))}</p></div>
			<div class="zms-toolbar">
				<input type="search" id="zms-search" placeholder="${esc(t('Domain…'))}">
				<select id="zms-verdict"><option value="">${esc(t('All'))}</option>${Object.entries(LINK_VERDICTS).map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join('')}</select>
			</div>
			<div id="zms-list"><div class="icon-loading zms-loading"></div></div>`
		const kinds = { domain: t('Domain'), file: t('File'), url: t('Link') }
		const load = async () => {
			const list = document.getElementById('zms-list')
			try {
				const items = await api('GET', '/links' + query({ verdict: document.getElementById('zms-verdict').value, search: document.getElementById('zms-search').value }))
				if (!items.length) {
					list.innerHTML = `<div class="zms-empty">${esc(t('No link checked yet.'))}</div>`
					return
				}
				list.innerHTML = `<table class="zms-table"><thead><tr><th>${esc(t('Type'))}</th><th>${esc(t('Value'))}</th><th>${esc(t('Verdict'))}</th><th>VirusTotal</th><th>URLhaus</th><th>ANY.RUN</th><th>${esc(t('Seen'))}</th><th></th></tr></thead><tbody>
					${items.map(s => `<tr>
						<td>${esc(kinds[s.kind] || s.kind)}</td>
						<td class="zms-url"><code>${esc(s.value)}</code></td>
						<td>${badge(s.verdict, LINK_VERDICTS)}</td>
						<td class="zms-nowrap">${s.vt.verdict ? `${esc(s.vt.malicious)}/${esc(s.vt.engines)}` : '—'}${s.vt.link ? ` <a href="${esc(s.vt.link)}" target="_blank" rel="noopener noreferrer">↗</a>` : ''}</td>
						<td>${s.urlhaus.verdict ? badge(s.urlhaus.verdict, LINK_VERDICTS) : '—'}</td>
						<td class="zms-nowrap">${s.anyrun.verdict ? badge(s.anyrun.verdict, LINK_VERDICTS) : (s.anyrun.pending ? '…' : '—')}${s.anyrun.link ? ` <a href="${esc(s.anyrun.link)}" target="_blank" rel="noopener noreferrer">↗</a>` : ''}</td>
						<td class="zms-nowrap">${esc(shortDate(s.lastSeenAt))}</td>
						<td>${s.kind === 'url' && state.anyrun !== 'off' && !s.anyrun.pending ? `<button class="zms-small-btn" data-scan="${s.id}">${esc(t('Sandbox'))}</button>` : ''}</td>
					</tr>`).join('')}</tbody></table>`
				list.querySelectorAll('[data-scan]').forEach(b => b.addEventListener('click', async () => {
					b.disabled = true
					try {
						await api('POST', `/links/${b.dataset.scan}/sandbox`)
						toast(t('ANY.RUN analysis started'), 'success')
						load()
					} catch (e) {
						toast(e.message, 'error')
						b.disabled = false
					}
				}))
			} catch (e) {
				list.innerHTML = errorBanner(e)
			}
		}
		document.getElementById('zms-verdict').addEventListener('change', load)
		let timer
		document.getElementById('zms-search').addEventListener('input', () => {
			clearTimeout(timer)
			timer = setTimeout(load, 300)
		})
		load()
	}

	async function renderDmarc() {
		root().innerHTML = `<div class="zms-header"><h2>${esc(t('DMARC reports'))}</h2>
			<p class="zms-muted">${esc(t('Aggregate reports (Google, Microsoft, Yahoo…) are filed in "{folder}" and summarised here. Failures from unknown IP addresses may reveal someone spoofing your domain, or a legitimate service missing from your SPF/DKIM setup.', { folder: (state.folders || {}).dmarc || 'DMARC reports' }))}</p></div>
			<div id="zms-list"><div class="icon-loading zms-loading"></div></div>`
		const list = document.getElementById('zms-list')
		try {
			const items = await api('GET', '/dmarc?days=60')
			if (!items.length) {
				list.innerHTML = `<div class="zms-empty">${esc(t('No DMARC report received during the last 60 days.'))}</div>`
				return
			}
			const total = items.reduce((sum, d) => sum + d.total, 0)
			const failed = items.reduce((sum, d) => sum + d.failed, 0)
			const day = ts => new Date(ts * 1000).toLocaleDateString()
			list.innerHTML = `<div class="zms-cards">${card(t('Reported messages'), total, 'info')}${card(t('Compliant'), total - failed, 'ok')}${card(t('Failing'), failed, failed ? 'bad' : 'ok')}</div>
				<table class="zms-table"><thead><tr><th>${esc(t('Period'))}</th><th>${esc(t('Reporter'))}</th><th>${esc(t('Domain'))}</th><th>${esc(t('Policy'))}</th><th>${esc(t('Messages'))}</th><th>${esc(t('Failures'))}</th><th>${esc(t('Failing sources'))}</th></tr></thead><tbody>
				${items.map(d => `<tr>
					<td class="zms-nowrap">${esc(day(d.dateBegin))} → ${esc(day(d.dateEnd))}</td>
					<td>${esc(d.org || '?')}</td><td>${esc(d.domain || '')}</td><td>${esc(d.policy || '')}</td>
					<td>${esc(d.total)}</td>
					<td><span class="zms-badge zms-${d.failed ? 'bad' : 'ok'}">${esc(d.failed)}</span></td>
					<td class="zms-small">${(d.failing || []).map(f => `<code>${esc(f.ip)}</code> (${esc(f.count)})`).join(', ')}</td>
				</tr>`).join('')}</tbody></table>`
		} catch (e) {
			list.innerHTML = errorBanner(e)
		}
	}

	document.addEventListener('DOMContentLoaded', () => {
		setupNavigation()
		show(location.hash.slice(1) || 'inbox', true)
	})
})()

/**
 * SubnetMaster AI — SOC Dashboard client (v2)
 */
const SocDashboard = (() => {
    let selectedAlertId = null;
    let pollTimer = null;
    let searchTimer = null;
    const i18n = window.SOC_I18N || {};

    const sevClass = (s) => (s || 'medium').toLowerCase();

    async function fetchJson(url, opts = {}) {
        const res = await fetch(url, opts);
        return res.json();
    }

    function renderKpis(metrics) {
        const ac = metrics.alert_counts || {};
        const items = [
            { label: 'Critical', value: ac.critical || 0, cls: 'critical' },
            { label: 'High', value: ac.high || 0, cls: 'high' },
            { label: 'Medium', value: ac.medium || 0, cls: 'medium' },
            { label: 'Low', value: ac.low || 0, cls: 'low' },
            { label: 'Open Alerts', value: metrics.open_alerts || 0, cls: 'meta' },
            { label: 'SLA Breach', value: metrics.sla_breached || 0, cls: metrics.sla_breached ? 'critical' : 'meta' },
            { label: 'Incidents', value: metrics.open_incidents || 0, cls: 'meta' },
            { label: 'Mean Risk', value: metrics.mean_risk_score || 0, cls: 'meta' },
        ];
        const el = document.getElementById('soc-kpis');
        if (!el) return;
        el.innerHTML = items.map(i => `
            <div class="soc-kpi ${i.cls}">
                <div class="soc-kpi-label">${i.label}</div>
                <div class="soc-kpi-value">${i.value}</div>
            </div>
        `).join('');
    }

    function renderTrend(trends) {
        const el = document.getElementById('soc-trend-chart');
        if (!el || !trends?.length) return;
        const max = Math.max(...trends.map(t => t.count), 1);
        el.innerHTML = `<div class="soc-bar-chart">${trends.map(t => `
            <div class="soc-bar-col" title="${t.hour}: ${t.count}">
                <div class="soc-bar-fill" style="height:${Math.max(4, (t.count / max) * 100)}%"></div>
                <span class="soc-bar-label">${t.hour}</span>
            </div>
        `).join('')}</div>`;
    }

    function renderEventMix(breakdown) {
        const el = document.getElementById('soc-event-mix');
        if (!el) return;
        const entries = Object.entries(breakdown || {}).sort((a, b) => b[1] - a[1]);
        if (!entries.length) {
            el.innerHTML = '<div class="soc-detail-empty" style="padding:16px">No events</div>';
            return;
        }
        const max = entries[0][1] || 1;
        el.innerHTML = entries.map(([k, v]) => `
            <div class="soc-mix-row">
                <span class="soc-mix-name">${escapeHtml(k)}</span>
                <div class="soc-mix-bar"><div style="width:${(v / max) * 100}%"></div></div>
                <span class="soc-mix-count">${v}</span>
            </div>
        `).join('');
    }

    function renderTopRisk(alerts) {
        const el = document.getElementById('soc-top-risk');
        if (!el) return;
        if (!alerts?.length) {
            el.innerHTML = '<div class="soc-detail-empty" style="padding:16px">No open alerts</div>';
            return;
        }
        el.innerHTML = alerts.map(a => `
            <div class="soc-top-risk-row" data-id="${a.id}">
                <span class="soc-risk-pill">${a.risk_score}</span>
                <div>
                    <div class="soc-alert-title">${escapeHtml(a.title)}</div>
                    <div class="soc-alert-meta">${escapeHtml(a.device)}</div>
                </div>
            </div>
        `).join('');
        el.querySelectorAll('.soc-top-risk-row').forEach(row => {
            row.addEventListener('click', () => selectAlert(row.dataset.id));
        });
    }

    function slaBadge(alert) {
        const sla = alert.sla;
        if (!sla || alert.status === 'resolved') return '';
        if (sla.breached) {
            return `<span class="soc-sla-badge breach">${i18n.sla_breach || 'SLA BREACH'}</span>`;
        }
        return `<span class="soc-sla-badge ok">${sla.remaining_minutes}m left</span>`;
    }

    function renderAlerts(alerts) {
        const el = document.getElementById('soc-alert-list');
        if (!el) return;
        if (!alerts.length) {
            el.innerHTML = '<div class="soc-detail-empty">No alerts in queue</div>';
            return;
        }
        el.innerHTML = alerts.map(a => `
            <div class="soc-alert-row ${a.id === selectedAlertId ? 'selected' : ''}" data-id="${a.id}">
                <span class="soc-sev ${sevClass(a.severity)}">${a.severity}</span>
                <div>
                    <div class="soc-alert-title">${escapeHtml(a.title)} ${slaBadge(a)}</div>
                    <div class="soc-alert-meta">${escapeHtml(a.device)} · ${escapeHtml(a.ip || '—')} · ${formatTime(a.timestamp)}</div>
                </div>
                <span class="soc-risk-pill">${a.risk_score}</span>
            </div>
        `).join('');

        el.querySelectorAll('.soc-alert-row').forEach(row => {
            row.addEventListener('click', () => selectAlert(row.dataset.id));
        });
    }

    function renderAssets(assets) {
        const el = document.getElementById('soc-assets');
        if (!el) return;
        el.innerHTML = (assets || []).map(a => `
            <div class="soc-asset-row">
                <div>
                    <span class="soc-crit-dot ${a.criticality || 'medium'}"></span>
                    <span class="soc-asset-name">${escapeHtml(a.name)}</span>
                    <div class="soc-asset-ip">${escapeHtml(a.ip)} · ${escapeHtml(a.type || '')}</div>
                </div>
            </div>
        `).join('');
    }

    function renderIncidents(incidents) {
        const el = document.getElementById('soc-incidents');
        if (!el) return;
        if (!incidents.length) {
            el.innerHTML = '<div class="soc-detail-empty" style="padding:20px">No incidents</div>';
            return;
        }
        el.innerHTML = incidents.map(i => `
            <div class="soc-incident-row">
                <strong>${escapeHtml(i.id)}</strong> · ${escapeHtml(i.title)}<br>
                <span class="soc-sev ${sevClass(i.severity)}" style="margin-top:4px">${i.status}</span>
            </div>
        `).join('');
    }

    async function selectAlert(id) {
        selectedAlertId = id;
        const data = await fetchJson(`/api/soc/alerts/${id}`);
        if (!data.success) return;

        const a = data.alert;
        document.querySelectorAll('.soc-alert-row').forEach(r => {
            r.classList.toggle('selected', r.dataset.id === id);
        });

        const mitre = a.mitre || {};
        const sla = a.sla || {};
        const el = document.getElementById('soc-detail');
        el.innerHTML = `
            <div class="soc-detail">
                <h3>${escapeHtml(a.title)}</h3>
                <span class="soc-sev ${sevClass(a.severity)}">${a.severity}</span>
                <span class="soc-risk-pill" style="margin-left:8px">Risk ${a.risk_score}</span>
                ${slaBadge(a)}
                <div class="soc-mitre-tag">
                    <i class="fas fa-shield-halved"></i>
                    ${escapeHtml(mitre.tactic)} · ${escapeHtml(mitre.technique)} · ${escapeHtml(mitre.name)}
                </div>
                <p style="font-size:0.85rem;color:var(--soc-muted);margin:0 0 12px">${escapeHtml(a.description)}</p>
                <dl class="soc-detail-grid">
                    <dt>Device</dt><dd>${escapeHtml(a.device)}</dd>
                    <dt>IP</dt><dd>${escapeHtml(a.ip || '—')}</dd>
                    <dt>Status</dt><dd>${escapeHtml(a.status)}</dd>
                    <dt>Source</dt><dd>${escapeHtml(a.source)}</dd>
                    <dt>SLA</dt><dd>${sla.breached ? 'BREACHED' : sla.remaining_minutes + 'm remaining'} / ${sla.sla_minutes}m</dd>
                    <dt>Asset</dt><dd>${escapeHtml(a.enrichment?.asset_name || '—')}</dd>
                </dl>
                <div class="soc-playbooks" id="soc-playbook-btns"></div>
                <div id="soc-playbook-output"></div>
                <ul class="soc-timeline">
                    ${(a.timeline || []).map(t => `<li><strong>${escapeHtml(t.action)}</strong> — ${escapeHtml(t.detail)} <em>${formatTime(t.at)}</em></li>`).join('')}
                </ul>
                <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap">
                    <button class="soc-btn" data-action="ack" data-id="${a.id}">Acknowledge</button>
                    <button class="soc-btn" data-action="resolve" data-id="${a.id}">Resolve</button>
                    <button class="soc-btn soc-btn-primary" data-action="incident" data-id="${a.id}">Create Incident</button>
                </div>
            </div>
        `;

        const pbs = data.playbooks || [];
        const pbEl = document.getElementById('soc-playbook-btns');
        pbEl.innerHTML = pbs.map(p => {
            const icon = p.id.includes('telegram') || p.id === 'notify_ops' ? 'fa-telegram' : 'fa-bolt';
            const fab = p.id.includes('telegram') || p.id === 'notify_ops' ? 'fab' : 'fas';
            return `<button class="soc-btn" data-playbook="${p.id}" data-alert="${a.id}" title="${escapeHtml(p.description)}">
                <i class="${fab} ${icon}"></i> ${escapeHtml(p.name)}
            </button>`;
        }).join('');

        pbEl.querySelectorAll('[data-playbook]').forEach(btn => {
            btn.addEventListener('click', () => runPlaybook(btn.dataset.playbook, btn.dataset.alert));
        });

        el.querySelectorAll('[data-action]').forEach(btn => {
            btn.addEventListener('click', () => handleAction(btn.dataset.action, btn.dataset.id));
        });
    }

    async function runPlaybook(playbookId, alertId) {
        const out = document.getElementById('soc-playbook-output');
        out.innerHTML = '<p style="color:var(--soc-muted)">Running playbook...</p>';

        const data = await fetchJson(`/api/soc/playbooks/${playbookId}/run`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ alert_id: alertId }),
        });

        if (!data.success) {
            out.innerHTML = `<p style="color:var(--soc-critical)">${escapeHtml(data.error)}</p>`;
            return;
        }

        let html = `<p class="soc-pb-success">✓ ${escapeHtml(data.playbook)} executed</p>`;
        if (data.telegram?.success) {
            html += `<p style="color:var(--soc-accent);font-size:0.8rem"><i class="fab fa-telegram"></i> ${i18n.telegram_sent || 'Telegram sent'} #${data.telegram.message_id}</p>`;
        }
        if (data.acl_config) {
            html += `<pre class="soc-cli-output">${escapeHtml(data.acl_config)}</pre>`;
        }
        if (data.steps) {
            html += `<ul>${data.steps.map(s => `<li style="font-size:0.75rem">${escapeHtml(s)}</li>`).join('')}</ul>`;
        }
        if (data.message) {
            html += `<pre class="soc-cli-output">${escapeHtml(data.message)}</pre>`;
        }
        out.innerHTML = html;
        refresh();
        if (selectedAlertId === alertId) selectAlert(alertId);
    }

    async function handleAction(action, alertId) {
        if (action === 'incident') {
            const title = prompt('Incident title:', 'Security incident investigation');
            if (!title) return;
            await fetchJson('/api/soc/incidents', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ title, alert_ids: [alertId], severity: 'high' }),
            });
        } else {
            const status = action === 'ack' ? 'acknowledged' : 'resolved';
            await fetchJson(`/api/soc/alerts/${alertId}/status`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ status }),
            });
        }
        refresh();
        if (selectedAlertId === alertId) selectAlert(alertId);
    }

    async function refresh() {
        const sev = document.getElementById('soc-filter-sev')?.value || '';
        const status = document.getElementById('soc-filter-status')?.value || '';
        let url = '/api/soc/dashboard';
        const params = new URLSearchParams();
        if (sev) params.set('severity', sev);
        if (status) params.set('status', status);
        if (params.toString()) url += '?' + params.toString();

        const data = await fetchJson(url);
        if (!data.success) return;

        const m = data.metrics;
        renderKpis(m);
        renderAlerts(data.alerts);
        renderAssets(m.assets);
        renderIncidents(data.incidents);
        renderTrend(m.alert_trends);
        renderEventMix(m.event_breakdown);
        renderTopRisk(m.top_risk_alerts);

        const tgEl = document.getElementById('soc-tg-status');
        if (tgEl && m.telegram_configured !== undefined) {
            tgEl.classList.toggle('configured', m.telegram_configured);
            tgEl.classList.toggle('missing', !m.telegram_configured);
        }

        if (selectedAlertId && data.alerts.find(a => a.id === selectedAlertId)) {
            document.querySelector(`.soc-alert-row[data-id="${selectedAlertId}"]`)?.classList.add('selected');
        }
    }

    async function doSearch(q) {
        if (!q || q.length < 2) {
            refresh();
            return;
        }
        const data = await fetchJson(`/api/soc/alerts/search?q=${encodeURIComponent(q)}`);
        if (data.success) renderAlerts(data.alerts);
    }

    function formatTime(iso) {
        if (!iso) return '—';
        try {
            return new Date(iso).toLocaleString();
        } catch {
            return iso;
        }
    }

    function escapeHtml(s) {
        if (!s) return '';
        const d = document.createElement('div');
        d.textContent = s;
        return d.innerHTML;
    }

    function initSettings() {
        const modal = document.getElementById('soc-settings-modal');
        const openBtn = document.getElementById('soc-settings-btn');
        const closeBtn = document.getElementById('soc-settings-close');
        const form = document.getElementById('soc-settings-form');

        openBtn?.addEventListener('click', () => { modal.style.display = 'flex'; });
        closeBtn?.addEventListener('click', () => { modal.style.display = 'none'; });
        modal?.addEventListener('click', (e) => {
            if (e.target === modal) modal.style.display = 'none';
        });

        form?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(form);
            const payload = {
                auto_notify_critical: fd.get('auto_notify_critical') === 'on',
                auto_notify_high: fd.get('auto_notify_high') === 'on',
                auto_notify_medium: fd.get('auto_notify_medium') === 'on',
                sla_critical_minutes: parseInt(fd.get('sla_critical_minutes'), 10),
                sla_high_minutes: parseInt(fd.get('sla_high_minutes'), 10),
                sla_medium_minutes: parseInt(fd.get('sla_medium_minutes'), 10),
            };
            await fetchJson('/api/soc/settings', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            modal.style.display = 'none';
            alert(i18n.settings_saved || 'Settings saved');
            refresh();
        });
    }

    function initPktScan() {
        const drop = document.getElementById('soc-pkt-drop');
        const input = document.getElementById('soc-pkt-file');
        const form = document.getElementById('soc-pkt-scan-form');
        const results = document.getElementById('soc-pkt-results');
        const btn = document.getElementById('soc-pkt-scan-btn');
        const fname = document.getElementById('soc-pkt-filename');
        if (!form) return;

        drop?.addEventListener('click', () => input?.click());
        drop?.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('drag-over'); });
        drop?.addEventListener('dragleave', () => drop.classList.remove('drag-over'));
        drop?.addEventListener('drop', (e) => {
            e.preventDefault();
            drop.classList.remove('drag-over');
            if (e.dataTransfer.files[0]) {
                input.files = e.dataTransfer.files;
                fname.textContent = e.dataTransfer.files[0].name;
            }
        });
        input?.addEventListener('change', () => {
            if (input.files[0]) fname.textContent = input.files[0].name;
        });

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!input?.files[0]) return;
            btn.disabled = true;
            btn.innerHTML = `<i class="fas fa-spinner fa-spin"></i> ${i18n.pkt_scanning || 'Scanning...'}`;

            const fd = new FormData();
            fd.append('pkt_file', input.files[0]);
            fd.append('ingest_alerts', document.getElementById('soc-pkt-ingest')?.checked ? 'true' : 'false');

            try {
                const res = await fetch('/api/soc/scan-pkt', { method: 'POST', body: fd });
                const data = await res.json();
                if (!data.success) {
                    results.style.display = 'block';
                    results.innerHTML = `<p class="soc-scan-error">${escapeHtml(data.error)}</p>`;
                    return;
                }
                renderPktScanResults(data);
                refresh();
            } finally {
                btn.disabled = false;
                btn.innerHTML = `<i class="fas fa-radar"></i> Scan Network Security`;
            }
        });
    }

    function renderPktScanResults(data) {
        const el = document.getElementById('soc-pkt-results');
        if (!el) return;
        el.style.display = 'block';

        const verdict = i18n.lang === 'az' ? data.verdict_az : data.verdict_en;
        const tips = i18n.lang === 'az' ? data.tips_az : data.tips_en;
        const statusCls = data.status || 'fair';

        const scanId = data.scan_id;
        let actions = '';
        if (scanId) {
            actions = `<div class="soc-scan-actions">
                <a href="/api/soc/scan-history/${scanId}/report.pdf" class="soc-btn" target="_blank"><i class="fas fa-file-pdf"></i> ${i18n.export_pdf || 'PDF'}</a>
                <a href="/api/soc/scan-history/${scanId}/hardening.txt" class="soc-btn" target="_blank"><i class="fas fa-terminal"></i> ${i18n.export_script || 'Script'}</a>
                <button type="button" class="soc-btn soc-btn-primary" data-red-team="${scanId}"><i class="fas fa-skull-crossbones"></i> ${i18n.red_team || 'Red Team'}</button>
            </div>`;
        }

        let html = `
            <div class="soc-scan-score ${statusCls}">
                <div class="soc-scan-grade">${data.grade}</div>
                <div>
                    <div class="soc-scan-score-val">${data.security_score}/100</div>
                    <div class="soc-scan-verdict">${escapeHtml(verdict)}</div>
                </div>
            </div>
            ${actions}
            <div class="soc-scan-meta">
                <span>${i18n.pkt_devices}: ${data.devices.routers} router, ${data.devices.switches} switch, ${data.devices.pcs} PC</span>
                <span>${i18n.pkt_findings}: ${data.total_findings}</span>
                ${data.soc_alerts_created ? `<span>${i18n.pkt_soc_created}: ${data.soc_alerts_created}</span>` : ''}
            </div>
        `;

        if (tips?.length) {
            html += `<ul class="soc-scan-tips">${tips.map(t => `<li>${escapeHtml(t)}</li>`).join('')}</ul>`;
        }

        for (const f of (data.findings || [])) {
            const desc = i18n.lang === 'az' ? f.description_az : f.description_en;
            html += `
                <article class="soc-scan-finding ${f.severity}">
                    <div class="soc-scan-finding-head">
                        <span class="soc-sev ${f.severity}">${f.severity}</span>
                        <strong>${escapeHtml(f.title)}</strong>
                        <span class="soc-scan-device">${escapeHtml(f.device)}</span>
                    </div>
                    <p>${escapeHtml(desc)}</p>
                    ${f.fix_cli?.length ? `<pre class="soc-cli-output">${escapeHtml(f.fix_cli.join('\n'))}</pre>` : ''}
                </article>
            `;
        }

        el.innerHTML = html;
        el.querySelector('[data-red-team]')?.addEventListener('click', async (e) => {
            const id = e.currentTarget.dataset.redTeam;
            const res = await fetchJson(`/api/soc/scan-history/${id}/red-team`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
            alert(res.success ? `${i18n.red_team_done}: ${res.alerts_created}` : res.error);
            refresh();
        });
        el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        loadScanHistory();
    }

    async function loadScanHistory() {
        const el = document.getElementById('soc-scan-history');
        if (!el) return;
        const data = await fetchJson('/api/soc/scan-history');
        if (!data.success || !data.scans?.length) {
            el.innerHTML = '<p class="soc-scan-history-empty">No scans yet</p>';
            return;
        }
        el.innerHTML = data.scans.map((s, i) => {
            const prev = data.scans[i + 1];
            let delta = '';
            if (prev) {
                const diff = s.security_score - prev.security_score;
                if (diff > 0) delta = `<span class="soc-scan-delta up">+${diff} ${i18n.score_improved || ''}</span>`;
                else if (diff < 0) delta = `<span class="soc-scan-delta down">${diff}</span>`;
            }
            return `<div class="soc-scan-history-row">
                <span class="soc-scan-h-grade">${s.grade}</span>
                <div>
                    <strong>${s.security_score}/100</strong> · ${escapeHtml(s.filename)} ${delta}
                    <div class="soc-scan-h-meta">${formatTime(s.timestamp)} · ${s.total_findings} findings</div>
                </div>
                <a href="/api/soc/scan-history/${s.id}/report.pdf" class="soc-btn soc-btn-sm" target="_blank" title="PDF"><i class="fas fa-file-pdf"></i></a>
            </div>`;
        }).join('');
    }

    function init() {
        initPktScan();
        loadScanHistory();

        document.getElementById('soc-simulate-btn')?.addEventListener('click', async () => {
            await fetchJson('/api/soc/simulate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
            refresh();
        });

        document.getElementById('soc-reset-demo-btn')?.addEventListener('click', async () => {
            if (!confirm('Reset SOC to a clean lab baseline (5 demo alerts)? This deletes bloated local alert history.')) return;
            const data = await fetchJson('/api/soc/reset-demo', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
            if (!data.success) {
                alert(data.error || 'Reset failed');
                return;
            }
            alert(data.message || 'SOC demo reset complete');
            refresh();
        });

        document.getElementById('soc-telegram-test-btn')?.addEventListener('click', async () => {
            alert('Telegram for SOC is permanently disabled. Use the new multi-channel notifier instead.');
        });

        document.getElementById('soc-notify-test-btn')?.addEventListener('click', async () => {
            const btn = document.getElementById('soc-notify-test-btn');
            if (btn) btn.disabled = true;
            const data = await fetchJson('/api/soc/notify/test', { method: 'POST' });
            if (btn) btn.disabled = false;
            const channels = Object.keys(data.result?.channels || {}).join(', ') || 'app inbox';
            alert(`Test notification sent via: ${channels}`);
            refresh();
        });

        document.getElementById('soc-filter-sev')?.addEventListener('change', refresh);
        document.getElementById('soc-filter-status')?.addEventListener('change', refresh);

        document.getElementById('soc-search')?.addEventListener('input', (e) => {
            clearTimeout(searchTimer);
            searchTimer = setTimeout(() => doSearch(e.target.value.trim()), 300);
        });

        initSettings();
        refresh();
        pollTimer = setInterval(refresh, 8000);
    }

    return { init, refresh };
})();

document.addEventListener('DOMContentLoaded', () => SocDashboard.init());
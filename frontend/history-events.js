(() => {
    const API = 'http://127.0.0.1:5000';
    const $ = (id) => document.getElementById(id);
    const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[char]);
    const riskClass = (value) => ({
        SAFE: 'risk-low',
        SUSPICIOUS: 'risk-medium',
        HIGH_RISK: 'risk-high',
        UNKNOWN: 'risk-unknown'
    }[value] || 'risk-unknown');
    const PAGE_SIZE = 25;
    let page = 1;
    let total = 0;
    let searchTimer;

    async function request(path) {
        const key = localStorage.getItem('sentinelApiKey') || '';
        const response = await fetch(API + path, {
            headers: key ? { 'X-Sentinel-Key': key } : {},
            cache: 'no-store'
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(response.status === 401
                ? 'Unauthorized. Enter the configured API key in dashboard settings.'
                : body.error || `API request failed: ${response.status}`);
        }
        return body;
    }

    function queryString() {
        const params = new URLSearchParams({
            page: String(page),
            per_page: String(PAGE_SIZE)
        });
        const type = $('history-event-type').value;
        const category = $('history-risk-category').value;
        const search = $('history-event-search').value.trim();
        const date = $('history-event-date').value;
        if (type !== 'all') params.set('event_type', type);
        if (category !== 'all') params.set('risk_category', category);
        if (search) params.set('search', search);
        if (date) params.set('date', date);
        return params.toString();
    }

    function render(items) {
        const rows = $('history-event-rows');
        rows.innerHTML = items.length ? items.map((item) =>
            `<tr><td class="preview" title="${escapeHtml(item.event_uuid)}">` +
            `${escapeHtml(String(item.event_uuid).slice(0, 12))}</td>` +
            `<td><span class="type">${escapeHtml(item.event_type)}</span></td>` +
            `<td>${escapeHtml(item.detection_result || '—')}</td>` +
            `<td>${item.risk_score == null ? '—' : escapeHtml(item.risk_score)}</td>` +
            `<td><span class="risk ${riskClass(item.risk_category)}">` +
            `${escapeHtml(item.risk_category || 'UNKNOWN')}</span></td>` +
            `<td>${escapeHtml(item.source_platform || item.source || '—')}</td>` +
            `<td>${escapeHtml(new Date(item.created_at).toLocaleString())}</td>` +
            `<td><button class="btn secondary" data-open-event="${escapeHtml(item.event_uuid)}">` +
            'View</button></td></tr>'
        ).join('') : '<tr><td colspan="8" class="empty">No matching threat events.</td></tr>';
        $('history-count').textContent = total;
        $('history-high').textContent = items.filter((item) =>
            item.risk_category === 'HIGH_RISK'
        ).length;
        $('history-foot').textContent =
            `Page ${page} · ${items.length} records shown · ${total} matching events`;
        $('history-page-label').textContent = `Page ${page} of ${Math.max(1, Math.ceil(total / PAGE_SIZE))}`;
        $('history-page-prev').disabled = page <= 1;
        $('history-page-next').disabled = page * PAGE_SIZE >= total;
    }

    async function loadEvents() {
        try {
            const result = await request(`/api/threats?${queryString()}`);
            total = Number(result.total) || 0;
            render(Array.isArray(result.items) ? result.items : []);
        } catch (error) {
            $('history-event-rows').innerHTML =
                `<tr><td colspan="8" class="empty">${escapeHtml(error.message)}</td></tr>`;
            $('history-page-label').textContent = 'History unavailable';
        }
    }

    async function showEvent(eventId) {
        const panel = $('threat-event-detail');
        panel.hidden = false;
        panel.innerHTML = '<p>Loading complete analysis report…</p>';
        try {
            const item = await request(`/api/threats/${encodeURIComponent(eventId)}`);
            const report = item.analysis_report || {};
            panel.innerHTML = `<button class="btn secondary" id="close-event-detail">Close</button>` +
                `<div class="eyebrow">EVENT REPORT</div><h3>${escapeHtml(item.event_type)} · ` +
                `${escapeHtml(item.risk_category)}</h3><p><b>Event ID:</b> ${escapeHtml(item.event_uuid)}` +
                `<br><b>Result:</b> ${escapeHtml(item.detection_result || '—')}` +
                `<br><b>Risk score:</b> ${item.risk_score == null ? 'Unavailable' : escapeHtml(item.risk_score)}` +
                `<br><b>Source:</b> ${escapeHtml(item.source_platform || item.source || '—')}` +
                `<br><b>Timestamp:</b> ${escapeHtml(new Date(item.created_at).toLocaleString())}` +
                `<br><b>Reason:</b> ${escapeHtml(item.detection_reason || 'No reason was returned.')}` +
                `<br><b>Preview:</b> ${escapeHtml(item.input_preview || '—')}` +
                `<br><b>Processing:</b> ${escapeHtml(item.processing_status)}</p>` +
                `<h3>Analysis details</h3><pre>${escapeHtml(JSON.stringify(report, null, 2))}</pre>`;
            $('close-event-detail').addEventListener('click', () => {
                panel.hidden = true;
                const url = new URL(window.location.href);
                url.searchParams.delete('event');
                history.replaceState(null, '', url);
            });
        } catch (error) {
            panel.innerHTML = `<p>${escapeHtml(error.message)}</p>`;
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        if (!$('history-event-rows')) return;
        loadEvents();
        ['history-event-type', 'history-risk-category', 'history-event-date']
            .forEach((id) => $(id).addEventListener('change', () => {
                page = 1;
                loadEvents();
            }));
        $('history-event-search').addEventListener('input', () => {
            window.clearTimeout(searchTimer);
            searchTimer = window.setTimeout(() => {
                page = 1;
                loadEvents();
            }, 250);
        });
        $('refresh-history').addEventListener('click', loadEvents);
        $('history-page-prev').addEventListener('click', () => {
            page = Math.max(1, page - 1);
            loadEvents();
        });
        $('history-page-next').addEventListener('click', () => {
            page += 1;
            loadEvents();
        });
        $('history-event-rows').addEventListener('click', (event) => {
            const button = event.target.closest('[data-open-event]');
            if (button) showEvent(button.dataset.openEvent);
        });
        $('save-api-key')?.addEventListener('click', loadEvents);
        const eventId = new URLSearchParams(window.location.search).get('event');
        if (eventId) showEvent(eventId);
    });
})();

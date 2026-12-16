(() => {
    const API = 'http://127.0.0.1:5000';
    const $ = (id) => document.getElementById(id);
    const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[char]);
    const riskClass = (value) => {
        const level = String(value || '').toLowerCase();
        return ['low', 'medium', 'high'].includes(level) ? `risk-${level}` : 'risk-unknown';
    };

    async function get(path) {
        const key = localStorage.getItem('sentinelApiKey') || '';
        const response = await fetch(API + path, {
            headers: key ? { 'X-Sentinel-Key': key } : {}
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(body.error || `API request failed: ${response.status}`);
        return body;
    }

    async function refreshUrlDashboard() {
        try {
            const summary = await get('/api/analytics/summary');
            $('summary-url-analyses').textContent = summary.url_analyses ?? 0;
            $('summary-suspicious-urls').textContent = summary.suspicious_urls ?? 0;
            $('summary-high-urls').textContent = summary.high_risk_urls ?? 0;
            const date = summary.last_url_analysis_at
                ? new Date(summary.last_url_analysis_at)
                : null;
            $('summary-last-url').textContent =
                date && !Number.isNaN(date.getTime()) ? date.toLocaleString() : '—';
        } catch (error) {
            ['summary-url-analyses', 'summary-suspicious-urls', 'summary-high-urls']
                .forEach((id) => { $(id).textContent = '—'; });
            $('summary-last-url').textContent = 'Unavailable';
            $('url-threat-rows').innerHTML =
                `<tr><td colspan="6" class="empty">${escapeHtml(error.message)}</td></tr>`;
            return;
        }

        try {
            const result = await get('/api/events?event_type=url&limit=20');
            const threats = (Array.isArray(result.items) ? result.items : [])
                .filter((item) => ['medium', 'high'].includes(
                    String(item.risk_level || '').toLowerCase()
                )).slice(0, 5);
            $('url-threat-rows').innerHTML = threats.length
                ? threats.map((item) => {
                    const date = new Date(item.created_at);
                    return `<tr><td><span class="type">URL</span></td>` +
                        `<td class="preview">${escapeHtml(item.input_preview)}</td>` +
                        `<td class="score">${escapeHtml(item.risk_score)}</td>` +
                        `<td><span class="risk ${riskClass(item.risk_level)}">` +
                        `${escapeHtml(item.risk_level)}</span></td>` +
                        `<td>${escapeHtml(item.source || '—')}</td>` +
                        `<td>${escapeHtml(Number.isNaN(date.getTime()) ? '—' : date.toLocaleString())}</td></tr>`;
                }).join('')
                : '<tr><td colspan="6" class="empty">No suspicious URL events recorded.</td></tr>';
        } catch (error) {
            $('url-threat-rows').innerHTML =
                `<tr><td colspan="6" class="empty">${escapeHtml(error.message)}</td></tr>`;
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        refreshUrlDashboard();
        $('refresh-overview')?.addEventListener('click', refreshUrlDashboard);
        $('save-api-key')?.addEventListener('click', refreshUrlDashboard);
    });
})();

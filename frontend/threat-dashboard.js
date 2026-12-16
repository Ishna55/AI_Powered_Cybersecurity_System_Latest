(() => {
    const API = 'http://127.0.0.1:5000';
    const $ = (id) => document.getElementById(id);
    const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[char]);
    const dateText = (value) => {
        const date = new Date(value);
        return value && !Number.isNaN(date.getTime()) ? date.toLocaleString() : '—';
    };
    const riskClass = (value) => {
        const category = String(value || '').toUpperCase();
        const normalized = ({
        low: 'SAFE',
        medium: 'SUSPICIOUS',
        high: 'HIGH_RISK',
        unknown: 'UNKNOWN'
        }[String(value || '').toLowerCase()] || category);
        return ({
            SAFE: 'risk-low',
            SUSPICIOUS: 'risk-medium',
            HIGH_RISK: 'risk-high',
            UNKNOWN: 'risk-unknown'
        }[normalized] || 'risk-unknown');
    };
    let loading = false;

    async function get(path) {
        const key = localStorage.getItem('sentinelApiKey') || '';
        let response;
        try {
            response = await fetch(API + path, {
                headers: key ? { 'X-Sentinel-Key': key } : {},
                cache: 'no-store'
            });
        } catch {
            throw new Error('Backend is unreachable. The dashboard will retry automatically.');
        }
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(response.status === 401
                ? 'Authentication required. Set the configured API key in dashboard settings.'
                : body.error || `Backend returned HTTP ${response.status}.`);
        }
        return body;
    }

    function renderBars(containerId, values) {
        const container = $(containerId);
        const rows = Object.entries(values || {});
        if (!container) return;
        if (!rows.length) {
            container.innerHTML = '<p class="muted">No persisted data yet.</p>';
            return;
        }
        const maximum = Math.max(1, ...rows.map(([, count]) => Number(count) || 0));
        container.innerHTML = rows.map(([label, count]) => {
            const value = Number(count) || 0;
            const width = Math.round(value / maximum * 100);
            return `<div class="bar-row"><div class="bar-label"><span>${escapeHtml(label)}</span>` +
                `<b>${value}</b></div><div class="bar-track"><i style="width:${width}%"></i>` +
                '</div></div>';
        }).join('');
    }

    function renderDaily(items) {
        const container = $('live-daily-trends');
        if (!container) return;
        const rows = Array.isArray(items) ? items : [];
        if (!rows.some((item) => item.activities || item.threats)) {
            container.innerHTML = '<p class="muted">No saved activity in the last 7 days.</p>';
            return;
        }
        const maximum = Math.max(1, ...rows.map((item) => Number(item.activities) || 0));
        container.innerHTML = rows.map((item) => {
            const value = Number(item.activities) || 0;
            const width = Math.round(value / maximum * 100);
            return `<div class="bar-row"><div class="bar-label"><span>${escapeHtml(item.date)}</span>` +
                `<b>${value} activities · ${Number(item.threats) || 0} threats</b></div>` +
                `<div class="bar-track"><i style="width:${width}%"></i></div></div>`;
        }).join('');
    }

    function renderEvents(items) {
        const container = $('live-threat-rows');
        if (!container) return;
        container.innerHTML = items.length ? items.map((item) =>
            `<tr><td><a class="event-link" href="history.html?event=${encodeURIComponent(item.event_uuid)}">` +
            `${escapeHtml(String(item.event_uuid).slice(0, 8))}</a></td>` +
            `<td>${escapeHtml(item.event_type)}</td><td>${escapeHtml(item.detection_result || '—')}</td>` +
            `<td><span class="risk ${riskClass(item.risk_category)}">${escapeHtml(item.risk_category)}</span></td>` +
            `<td>${escapeHtml(dateText(item.created_at))}</td></tr>`
        ).join('') : '<tr><td colspan="5" class="empty">No saved threat events.</td></tr>';
    }

    function renderNotifications(items) {
        const container = $('live-notifications');
        if (!container) return;
        if (!items.length) {
            container.innerHTML = '<p class="muted">No threat notifications recorded.</p>';
            $('live-notification-summary').textContent = 'Notification history from backend storage';
            return;
        }
        const unread = items.filter((item) => !item.is_read).length;
        $('live-notification-summary').textContent =
            `${unread} unread of ${items.length} loaded alerts`;
        container.innerHTML = items.map((item) => {
            const id = item.notification_id ?? item.id;
            return `<article class="notification-item ${item.is_read ? 'is-read' : 'is-unread'}">` +
                `<span class="risk ${riskClass(item.risk_level === 'High' ? 'HIGH_RISK' : item.risk_level)}">` +
                `${escapeHtml(item.risk_level || 'Unknown')}</span><span class="notification-copy">` +
                `<b>${escapeHtml(item.title)}</b><small>${escapeHtml(item.short_description || item.body)}</small>` +
                `<small>Action: ${escapeHtml(item.recommended_action || 'Review the event details.')}</small></span>` +
                `<time>${escapeHtml(dateText(item.created_at))}</time><span class="notification-actions">` +
                `${item.is_read ? '<span class="read-label">READ</span>' :
                    `<button class="btn secondary" data-read-notification="${escapeHtml(id)}">Mark read</button>`}` +
                `<button class="btn secondary" data-clear-notification="${escapeHtml(id)}">Clear</button>` +
                '</span></article>';
        }).join('');
    }

    function renderOverview(overview) {
        const totals = overview.analysis_totals || {};
        const counters = overview.counters || {};
        const values = {
            'live-calls': totals.call,
            'live-messages': totals.sms,
            'live-urls': totals.url,
            'live-threats': counters.total_threats,
            'live-high': counters.high_risk,
            'live-suspicious': counters.suspicious,
            'live-safe': counters.safe,
            'live-unknown': counters.unknown
        };
        Object.entries(values).forEach(([id, value]) => {
            if ($(id)) $(id).textContent = Number(value) || 0;
        });
    }

    async function refresh() {
        if (loading || !$('live-state')) return;
        loading = true;
        try {
            const [overview, analytics, recent, notifications] = await Promise.all([
                get('/api/security/overview'),
                get('/api/security/analytics'),
                get('/api/threats/recent?limit=10'),
                get('/api/notifications?limit=10')
            ]);
            renderOverview(overview);
            renderBars('live-categories', analytics.categories);
            renderBars('live-risk-levels', analytics.risk_levels);
            renderBars('live-activity-types', analytics.activity_types);
            renderDaily(analytics.daily_trends);
            renderEvents(Array.isArray(recent.items) ? recent.items : []);
            renderNotifications(Array.isArray(notifications.items) ? notifications.items : []);
            $('live-state').textContent = 'Backend connected · polling';
            $('live-dot').classList.remove('offline');
            $('live-updated').textContent = `Updated ${new Date().toLocaleTimeString()}`;
        } catch (error) {
            $('live-state').textContent = 'Backend disconnected';
            $('live-dot').classList.add('offline');
            $('live-updated').textContent = error.message;
        } finally {
            loading = false;
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        if (!$('live-state')) return;
        $('live-notifications').addEventListener('click', async (event) => {
            const button = event.target.closest('[data-read-notification], [data-clear-notification]');
            if (!button) return;
            const id = button.dataset.readNotification || button.dataset.clearNotification;
            const action = button.dataset.readNotification
                ? `/api/notifications/${encodeURIComponent(id)}/read`
                : `/api/notifications/${encodeURIComponent(id)}`;
            const method = button.dataset.readNotification ? 'POST' : 'DELETE';
            button.disabled = true;
            try {
                const key = localStorage.getItem('sentinelApiKey') || '';
                const response = await fetch(API + action, {
                    method,
                    headers: key ? { 'X-Sentinel-Key': key } : {}
                });
                if (!response.ok) {
                    const body = await response.json().catch(() => ({}));
                    throw new Error(body.error || `Backend returned HTTP ${response.status}.`);
                }
                await refresh();
            } catch (error) {
                button.disabled = false;
                $('live-notification-summary').textContent = error.message;
            }
        });
        $('save-api-key')?.addEventListener('click', refresh);
        $('refresh-overview')?.addEventListener('click', refresh);
        refresh();
        window.setInterval(refresh, 10000);
    });
})();

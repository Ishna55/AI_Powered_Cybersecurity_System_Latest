(() => {
    const API = 'http://127.0.0.1:5000';
    const PAGE_SIZE = 20;
    let page = 1;
    let total = 0;
    let sortBy = 'created_at';
    let sortDir = 'desc';
    let searchTimer;
    const charts = {};

    const $ = (id) => document.getElementById(id);
    const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[char]);
    const dateText = (value) => {
        const date = new Date(value);
        return value && !Number.isNaN(date.getTime()) ? date.toLocaleString() : '—';
    };

    async function get(path) {
        const key = localStorage.getItem('sentinelApiKey') || '';
        let response;
        try {
            response = await fetch(API + path, {
                headers: key ? { 'X-Sentinel-Key': key } : {},
                cache: 'no-store'
            });
        } catch {
            throw new Error('Backend is unreachable.');
        }
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(response.status === 401
                ? 'Authentication required. Set the configured API key.'
                : body.error || `Backend returned HTTP ${response.status}.`);
        }
        return body;
    }

    async function downloadReport() {
        const button = $('download-security-report');
        if (!button) return;
        button.disabled = true;
        const params = new URLSearchParams();
        if ($('analytics-range').value === 'custom') {
            if ($('analytics-start-date').value) params.set('start_date', $('analytics-start-date').value);
            if ($('analytics-end-date').value) params.set('end_date', $('analytics-end-date').value);
        }
        const key = localStorage.getItem('sentinelApiKey') || '';
        try {
            const response = await fetch(`${API}/api/security/report/pdf${params.size ? `?${params}` : ''}`, {
                headers: key ? { 'X-Sentinel-Key': key } : {},
                cache: 'no-store'
            });
            if (!response.ok) {
                const body = await response.json().catch(() => ({}));
                throw new Error(body.error || `Report download failed: ${response.status}`);
            }
            const blob = await response.blob();
            const url = URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.href = url;
            link.download = 'sentinel-security-report.pdf';
            document.body.appendChild(link);
            link.click();
            link.remove();
            URL.revokeObjectURL(url);
        } catch (error) {
            $('advanced-error').hidden = false;
            $('advanced-error').textContent = error.message;
        } finally {
            button.disabled = false;
        }
    }

    function filterParams() {
        const params = new URLSearchParams();
        const range = $('analytics-range').value;
        if (range === 'custom') {
            if ($('analytics-start-date').value) params.set('start_date', $('analytics-start-date').value);
            if ($('analytics-end-date').value) params.set('end_date', $('analytics-end-date').value);
        } else {
            params.set('range', range);
        }
        const eventType = $('analytics-event-type').value;
        const category = $('analytics-risk-category').value;
        const source = $('analytics-source').value;
        if (eventType !== 'all') params.set('event_type', eventType);
        if (category !== 'all') params.set('risk_category', category);
        if (source) params.set('source', source);
        return params;
    }

    function chartConfig(type, labels, values, colors, options = {}) {
        if (typeof Chart === 'undefined') return null;
        return {
            type,
            data: {
                labels,
                datasets: [{
                    label: options.label || 'Events',
                    data: values,
                    backgroundColor: colors,
                    borderColor: options.borderColor || colors,
                    borderWidth: 1,
                    tension: 0.35,
                    fill: options.fill || false
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: type === 'doughnut', labels: { color: '#aebbd0' } }
                },
                scales: type === 'doughnut' ? {} : {
                    x: { ticks: { color: '#8d9aaf' }, grid: { color: 'rgba(143,160,185,.12)' } },
                    y: { beginAtZero: true, ticks: { precision: 0, color: '#8d9aaf' }, grid: { color: 'rgba(143,160,185,.12)' } }
                }
            }
        };
    }

    function renderChart(id, config) {
        if (!config) return;
        if (charts[id]) charts[id].destroy();
        const canvas = $(id);
        if (canvas) charts[id] = new Chart(canvas, config);
    }

    function setText(id, value) {
        if ($(id)) $(id).textContent = value;
    }

    async function loadOverview() {
        $('advanced-loading').hidden = false;
        $('advanced-loading').innerHTML = '<b>Loading analytics…</b>';
        $('advanced-error').hidden = true;
        try {
            const params = filterParams();
            const [overview, trends] = await Promise.all([
                get(`/api/analytics/overview?${params.toString()}`),
                get(`/api/analytics/threat-trends?granularity=${encodeURIComponent($('analytics-granularity').value)}&${params.toString()}`)
            ]);
            const item = overview.overview;
            setText('analytics-total-events', item.total_events);
            setText('analytics-safe', item.safe);
            setText('analytics-suspicious', item.suspicious);
            setText('analytics-high-risk', item.high_risk);
            setText('analytics-unknown', item.unknown);
            setText('analytics-unread', item.unread_alerts);
            setText('advanced-range-label', `Actual database records · ${overview.filters.display_start || overview.filters.start_date || 'Selected range'} to ${overview.filters.display_end || overview.filters.end_date || 'selected end'}`);

            const categories = overview.threat_distribution;
            renderChart('chart-threat-distribution', chartConfig(
                'doughnut',
                ['Safe', 'Suspicious', 'High risk', 'Unknown'],
                [categories.SAFE, categories.SUSPICIOUS, categories.HIGH_RISK, categories.UNKNOWN],
                ['#5bd6a1', '#ffc078', '#ff788c', '#8fa1b8']
            ));
            const types = overview.threat_types;
            renderChart('chart-threat-types', chartConfig(
                'bar',
                ['Phone calls', 'SMS', 'URLs'],
                [types.call, types.sms, types.url],
                ['#57a5ff', '#9d79ff', '#55d6c3'],
                { label: 'Events' }
            ));
            const risks = overview.risk_distribution;
            renderChart('chart-risk-distribution', chartConfig(
                'bar',
                ['Low', 'Medium', 'High', 'Unknown'],
                [risks.Low, risks.Medium, risks.High, risks.Unknown],
                ['#5bd6a1', '#ffc078', '#ff788c', '#8fa1b8'],
                { label: 'Events' }
            ));
            const trendLabels = trends.current.map((row) => row.date);
            const currentValues = trends.current.map((row) => row.threats);
            const previousMap = new Map(trends.previous.map((row) => [row.date, row.threats]));
            const previousValues = trends.previous.map((row) => row.threats);
            renderChart('chart-threat-trend', chartConfig(
                'line',
                trendLabels,
                currentValues,
                ['#57a5ff'],
                { label: 'Current period threats', borderColor: '#57a5ff', fill: true }
            ));
            if (charts['chart-threat-trend']) {
                charts['chart-threat-trend'].data.datasets.push({
                    label: 'Previous period threats',
                    data: previousValues,
                    borderColor: '#9d79ff',
                    backgroundColor: 'rgba(157,121,255,.12)',
                    tension: 0.35,
                    fill: false
                });
                charts['chart-threat-trend'].update();
            }
            const comparison = trends.difference === 0
                ? 'No change from the previous period.'
                : `${trends.difference > 0 ? 'Increase' : 'Decrease'} of ${Math.abs(trends.difference)} threats (${Math.abs(trends.percent_change)}%).`;
            setText('trend-comparison', `${comparison} Current: ${trends.current_threats}; Previous: ${trends.previous_threats}.`);

            const ti = overview.threat_intelligence;
            $('advanced-threat-intelligence').innerHTML =
                `<article class="kpi"><div>Total reputation checks</div><strong>${ti.total_checks}</strong></article>` +
                `<article class="kpi"><div>Malicious indicators</div><strong>${ti.malicious_indicators}</strong></article>` +
                `<article class="kpi"><div>Unknown indicators</div><strong>${ti.unknown_indicators}</strong></article>` +
                `<article class="kpi"><div>Provider failures</div><strong>${ti.provider_failures}</strong></article>` +
                `<article class="kpi"><div>Configured providers</div><strong>${ti.providers.length}</strong><small>${escapeHtml(ti.providers.join(', ') || 'None available')}</small></article>`;
            $('advanced-loading').innerHTML = '<b>Analytics updated</b>';
            await loadTable();
        } catch (error) {
            $('advanced-loading').innerHTML = '<b>Analytics unavailable</b>';
            $('advanced-error').hidden = false;
            $('advanced-error').textContent = error.message;
            $('analytics-event-rows').innerHTML =
                `<tr><td colspan="8" class="empty">${escapeHtml(error.message)}</td></tr>`;
        }
    }

    async function loadTable() {
        const params = filterParams();
        params.set('page', String(page));
        params.set('per_page', String(PAGE_SIZE));
        params.set('sort_by', sortBy);
        params.set('sort_dir', sortDir);
        const search = $('analytics-table-search').value.trim();
        if (search) params.set('search', search);
        try {
            const result = await get(`/api/threats?${params.toString()}`);
            total = Number(result.total) || 0;
            const items = Array.isArray(result.items) ? result.items : [];
            $('analytics-event-rows').innerHTML = items.length ? items.map((item) => {
                const category = item.risk_category || 'UNKNOWN';
                const riskClass = {
                    SAFE: 'risk-low',
                    SUSPICIOUS: 'risk-medium',
                    HIGH_RISK: 'risk-high',
                    UNKNOWN: 'risk-unknown'
                }[category] || 'risk-unknown';
                return `<tr><td class="preview" title="${escapeHtml(item.event_uuid)}">${escapeHtml(String(item.event_uuid).slice(0, 12))}</td>` +
                    `<td><span class="type">${escapeHtml(item.event_type)}</span></td>` +
                    `<td>${escapeHtml(item.source_platform || item.source || '—')}</td>` +
                    `<td>${item.risk_score == null ? '—' : escapeHtml(item.risk_score)}</td>` +
                    `<td><span class="risk ${riskClass}">${escapeHtml(category)}</span></td>` +
                    `<td>${escapeHtml(item.detection_result || '—')}</td>` +
                    `<td>${escapeHtml(dateText(item.created_at))}</td>` +
                    `<td>${escapeHtml(item.processing_status || 'processed')}</td></tr>`;
            }).join('') : '<tr><td colspan="8" class="empty">No matching threat events.</td></tr>';
            $('analytics-table-summary').textContent = `${total} matching database events`;
            const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
            $('analytics-page-label').textContent = `Page ${page} of ${pages}`;
            $('analytics-page-prev').disabled = page <= 1;
            $('analytics-page-next').disabled = page >= pages;
        } catch (error) {
            $('analytics-event-rows').innerHTML =
                `<tr><td colspan="8" class="empty">${escapeHtml(error.message)}</td></tr>`;
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        if (!$('advanced-analytics')) return;
        const range = $('analytics-range');
        range.addEventListener('change', () => {
            const custom = range.value === 'custom';
            $('analytics-custom-start-wrap').hidden = !custom;
            $('analytics-custom-end-wrap').hidden = !custom;
            if (!custom) {
                page = 1;
                loadOverview();
            }
        });
        ['analytics-event-type', 'analytics-risk-category', 'analytics-source', 'analytics-granularity']
            .forEach((id) => $(id).addEventListener('change', () => {
                page = 1;
                loadOverview();
            }));
        ['analytics-start-date', 'analytics-end-date'].forEach((id) =>
            $(id).addEventListener('change', () => {
                if ($('analytics-start-date').value && $('analytics-end-date').value) {
                    page = 1;
                    loadOverview();
                }
            })
        );
        $('analytics-table-search').addEventListener('input', () => {
            window.clearTimeout(searchTimer);
            searchTimer = window.setTimeout(() => {
                page = 1;
                loadTable();
            }, 250);
        });
        document.querySelectorAll('.sort-header').forEach((button) =>
            button.addEventListener('click', () => {
                const next = button.dataset.sort;
                if (sortBy === next) sortDir = sortDir === 'asc' ? 'desc' : 'asc';
                else {
                    sortBy = next;
                    sortDir = 'asc';
                }
                page = 1;
                loadTable();
            })
        );
        $('analytics-page-prev').addEventListener('click', () => {
            page = Math.max(1, page - 1);
            loadTable();
        });
        $('analytics-page-next').addEventListener('click', () => {
            page += 1;
            loadTable();
        });
        $('refresh-overview')?.addEventListener('click', loadOverview);
        $('download-security-report')?.addEventListener('click', downloadReport);
        $('save-api-key')?.addEventListener('click', loadOverview);
        loadOverview();
    });
})();

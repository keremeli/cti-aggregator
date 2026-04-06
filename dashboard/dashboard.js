/* CTI Feed Aggregator — Dashboard JS (plain, no framework, no build step) */
(function () {
    "use strict";

    var API = "";
    var PER_PAGE = 50;
    var state = { page: 1, type: "", severity: "", source: "", search: "" };

    /* ---- DOM refs ---- */
    var $ = function (id) { return document.getElementById(id); };
    var tbody      = $("tbody"),       statsEl    = $("stats");
    var pageInfo   = $("page-info"),   btnPrev    = $("btn-prev");
    var btnNext    = $("btn-next"),    searchIn   = $("search");
    var filterType = $("filter-type"), filterSev  = $("filter-severity");
    var filterFeed = $("filter-feed"), modalBg    = $("modal-bg");
    var modalEl    = $("modal"),       toastEl    = $("toast");

    /* ---- Helpers ---- */
    function qs(obj) {
        var p = [];
        for (var k in obj) { if (obj[k]) p.push(encodeURIComponent(k) + "=" + encodeURIComponent(obj[k])); }
        return p.length ? "?" + p.join("&") : "";
    }
    function esc(s) { var d = document.createElement("div"); d.appendChild(document.createTextNode(s)); return d.innerHTML; }
    function shortDate(iso) { return iso ? iso.replace("T", " ").substring(0, 19) : ""; }
    function badge(cls, txt) { return '<span class="badge badge-' + cls + '">' + txt + "</span>"; }
    function card(label, value, cls) {
        return '<div class="stat-card"><div class="label">' + label + '</div><div class="value ' + (cls||"") + '">' + Number(value).toLocaleString() + "</div></div>";
    }
    function extractTags(item) {
        var ext = item.extracted || {};
        var parts = [];
        if (ext["Tags"]) parts.push(ext["Tags"]);
        if (ext["Malware"]) parts.push(ext["Malware"]);
        if (ext["Vendor"]) parts.push(ext["Vendor"] + (ext["Product"] ? " " + ext["Product"] : ""));
        if (ext["Pulse Name"]) parts.push(ext["Pulse Name"]);
        if (ext["Event"]) parts.push(ext["Event"]);
        if (!parts.length && item.threat_category) parts.push(item.threat_category);
        return parts.join(", ").substring(0, 80);
    }
    function toast(msg) {
        toastEl.textContent = msg; toastEl.classList.add("show");
        setTimeout(function () { toastEl.classList.remove("show"); }, 2500);
    }

    /* ---- Tabs ---- */
    document.querySelectorAll(".tab").forEach(function (tab) {
        tab.addEventListener("click", function () {
            document.querySelectorAll(".tab").forEach(function (t) { t.classList.remove("active"); });
            document.querySelectorAll(".panel").forEach(function (p) { p.classList.remove("active"); });
            tab.classList.add("active");
            $(tab.getAttribute("data-panel")).classList.add("active");
            if (tab.getAttribute("data-panel") === "feeds-panel") { loadFeedStatus(); loadFeedRuns(); }
            if (tab.getAttribute("data-panel") === "settings-panel") loadSettings();
        });
    });

    /* ================================================================
       INDICATORS PANEL
       ================================================================ */

    function loadStats() {
        fetch(API + "/api/stats").then(function (r) { return r.json(); }).then(function (d) {
            statsEl.innerHTML =
                card("Total", d.total) +
                card("High", (d.by_severity && d.by_severity.high) || 0, "high") +
                card("Medium", (d.by_severity && d.by_severity.medium) || 0, "medium") +
                card("Low", (d.by_severity && d.by_severity.low) || 0, "low");
            if (d.by_feed) {
                /* reset and repopulate feed dropdown */
                filterFeed.innerHTML = '<option value="">All feeds</option>';
                Object.keys(d.by_feed).sort().forEach(function (f) {
                    var o = document.createElement("option"); o.value = f;
                    o.textContent = f + " (" + d.by_feed[f] + ")"; filterFeed.appendChild(o);
                });
            }
        }).catch(function () { statsEl.innerHTML = '<div class="loading">Failed to load stats</div>'; });
    }

    function loadIndicators() {
        var params = { page: state.page, per_page: PER_PAGE, type: state.type,
                       severity: state.severity, source: state.source, search: state.search };
        fetch(API + "/api/indicators" + qs(params)).then(function (r) { return r.json(); }).then(function (d) {
            if (!d.items || !d.items.length) {
                tbody.innerHTML = '<tr><td colspan="7" class="loading">No indicators found.</td></tr>';
            } else {
                var h = "";
                d.items.forEach(function (it) {
                    var tags = extractTags(it);
                    h += '<tr data-id="' + it.id + '" style="cursor:pointer">';
                    h += '<td class="val" title="' + esc(it.value) + '">' + esc(it.value) + "</td>";
                    h += "<td>" + badge("type", it.type) + "</td>";
                    h += "<td>" + badge(it.severity, it.severity) + "</td>";
                    h += "<td>" + esc(it.source_feed) + "</td>";
                    h += '<td class="val">' + esc(tags) + "</td>";
                    h += "<td>" + shortDate(it.collected_at) + "</td></tr>";
                });
                tbody.innerHTML = h;
            }
            pageInfo.textContent = "Page " + d.page + " / " + d.pages + " (" + Number(d.total).toLocaleString() + ")";
            btnPrev.disabled = d.page <= 1;
            btnNext.disabled = d.page >= d.pages;
        }).catch(function () { tbody.innerHTML = '<tr><td colspan="6" class="loading">Failed to load data.</td></tr>'; });
    }

    /* Detail modal */
    function showDetail(id) {
        fetch(API + "/api/indicators/" + id).then(function (r) { return r.json(); }).then(function (d) {
            var h = '<button class="close-btn" id="modal-close">&times;</button><h2>Indicator Detail</h2>';
            var fld = function(label, val) { return '<div class="field"><span class="lbl">' + label + '</span><span class="fval">' + esc(String(val)) + "</span></div>"; };
            [["Value",d.value],["Type",d.type],["Severity",d.severity],["Feed",d.source_feed],
             ["Category",d.threat_category],["Confidence",d.raw_confidence],["Collected",shortDate(d.collected_at)],
             ["Country",d.geo_country],["City",d.geo_city],["Registrar",d.whois_registrar],
             ["WHOIS Created",d.whois_created],["Sources",(d.source_urls||[]).join(", ")]
            ].forEach(function (f) { if (f[1]) h += fld(f[0], f[1]); });
            /* Extracted context fields */
            var ext = d.extracted || {};
            var extKeys = Object.keys(ext);
            if (extKeys.length) {
                h += '<h3>Feed Context</h3>';
                extKeys.forEach(function (k) { h += fld(k, ext[k]); });
            }
            /* Collapsible raw JSON */
            if (d.raw_record) {
                var pretty = d.raw_record;
                try { pretty = JSON.stringify(JSON.parse(d.raw_record), null, 2); } catch(e) {}
                h += "<details><summary>Show raw JSON</summary><pre>" + esc(pretty) + "</pre></details>";
            }
            modalEl.innerHTML = h; modalBg.classList.add("open");
            $("modal-close").addEventListener("click", closeModal);
        });
    }
    function closeModal() { modalBg.classList.remove("open"); }

    /* Indicator events */
    var debounce;
    searchIn.addEventListener("input", function () {
        clearTimeout(debounce); debounce = setTimeout(function () {
            state.search = searchIn.value.trim(); state.page = 1; loadIndicators();
        }, 350);
    });
    filterType.addEventListener("change", function () { state.type = this.value; state.page = 1; loadIndicators(); });
    filterSev.addEventListener("change", function () { state.severity = this.value; state.page = 1; loadIndicators(); });
    filterFeed.addEventListener("change", function () { state.source = this.value; state.page = 1; loadIndicators(); });
    btnPrev.addEventListener("click", function () { if (state.page > 1) { state.page--; loadIndicators(); } });
    btnNext.addEventListener("click", function () { state.page++; loadIndicators(); });
    tbody.addEventListener("click", function (e) { var r = e.target.closest("tr[data-id]"); if (r) showDetail(r.getAttribute("data-id")); });
    modalBg.addEventListener("click", function (e) { if (e.target === modalBg) closeModal(); });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeModal(); });

    /* ================================================================
       FEEDS PANEL
       ================================================================ */

    function loadFeedStatus() {
        Promise.all([
            fetch(API + "/api/scheduler/status").then(function (r) { return r.json(); }),
            fetch(API + "/api/settings").then(function (r) { return r.json(); })
        ]).then(function (results) {
            var sched = results[0], settings = results[1];
            var jobs = {};
            (sched.jobs || []).forEach(function (j) { jobs[j.id] = j; });
            var grid = $("feed-grid"); var h = "";
            (settings.feeds || []).forEach(function (f) {
                var job = jobs[f] || {};
                h += '<div class="feed-card"><div class="feed-name">' + esc(f) + "</div>";
                h += '<div class="feed-meta">Next run: ' + (job.next_run ? shortDate(job.next_run) : "not scheduled") + "</div>";
                h += '<div class="feed-meta">Interval: ' + (job.interval_minutes || "?") + " min</div>";
                h += '<div class="feed-actions"><button class="btn" data-feed="' + esc(f) + '">Collect Now</button></div></div>';
            });
            grid.innerHTML = h || '<div class="loading">No feeds configured.</div>';
        });
    }

    window._collectFeed = function (feed) {
        fetch(API + "/api/collect", { method: "POST", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ feed: feed || "" })
        }).then(function (r) { return r.json(); }).then(function (d) {
            toast(d.message || "Collection started");
        });
    };

    $("btn-collect-all").addEventListener("click", function () { window._collectFeed(""); });
    $("feed-grid").addEventListener("click", function (e) {
        var btn = e.target.closest("button[data-feed]");
        if (btn) window._collectFeed(btn.getAttribute("data-feed"));
    });

    function loadFeedRuns() {
        fetch(API + "/api/feed-runs").then(function (r) { return r.json(); }).then(function (d) {
            var tb = $("runs-tbody");
            if (!d.items || !d.items.length) { tb.innerHTML = '<tr><td colspan="5" class="loading">No runs yet.</td></tr>'; return; }
            var h = "";
            d.items.forEach(function (r) {
                h += "<tr><td>" + esc(r.feed_name) + "</td>";
                h += "<td>" + badge(r.status === "success" ? "ok" : "err", r.status) + "</td>";
                h += "<td>" + r.indicator_count + "</td>";
                h += "<td>" + shortDate(r.started_at) + "</td>";
                h += "<td>" + shortDate(r.finished_at || "") + "</td></tr>";
            });
            tb.innerHTML = h;
        });
    }

    /* ================================================================
       SETTINGS PANEL
       ================================================================ */

    function loadSettings() {
        fetch(API + "/api/settings").then(function (r) { return r.json(); }).then(function (d) {
            $("s-interval").value = d.collect_interval_minutes || 60;
            $("s-email").value = d.alert_email_to || "";
            $("s-alerting-on").checked = d.alerting_enabled || false;
            var sevs = d.alert_severities || [];
            $("sev-high").checked = sevs.indexOf("high") !== -1;
            $("sev-medium").checked = sevs.indexOf("medium") !== -1;
            $("sev-low").checked = sevs.indexOf("low") !== -1;
            $("smtp-status").textContent = d.smtp_configured ? "SMTP server configured" : "SMTP not configured — set SMTP_HOST in .env";
            var alertActive = d.alerting_enabled && (d.smtp_configured || d.slack_configured);
            var status = '<div style="margin-bottom:.3rem">Alerting: ' + badge(alertActive ? "ok" : "err", alertActive ? "enabled" : "disabled") + "</div>";
            status += '<div style="margin-bottom:.3rem">GeoIP: ' + badge(d.geoip_configured ? "ok" : "err", d.geoip_configured ? "active" : "missing") + "</div>";
            status += '<div style="margin-bottom:.3rem">OTX API: ' + badge(d.otx_configured ? "ok" : "err", d.otx_configured ? "active" : "no key") + "</div>";
            status += '<div style="margin-bottom:.3rem">Email: ' + badge(d.smtp_configured && d.alert_email_to ? "ok" : "err", d.smtp_configured && d.alert_email_to ? "active" : "inactive") + "</div>";
            status += '<div>Slack: ' + badge(d.slack_configured ? "ok" : "err", d.slack_configured ? "active" : "inactive") + "</div>";
            $("config-status").innerHTML = status;
        });
    }

    $("btn-save-schedule").addEventListener("click", function () {
        var val = parseInt($("s-interval").value, 10);
        if (!val || val < 1) { toast("Invalid interval"); return; }
        fetch(API + "/api/settings", { method: "PUT", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ collect_interval_minutes: val })
        }).then(function () { toast("Schedule updated to " + val + " min"); loadSettings(); });
    });

    $("btn-save-alerting").addEventListener("click", function () {
        var sevs = [];
        if ($("sev-high").checked) sevs.push("high");
        if ($("sev-medium").checked) sevs.push("medium");
        if ($("sev-low").checked) sevs.push("low");
        fetch(API + "/api/settings", { method: "PUT", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ alerting_enabled: $("s-alerting-on").checked, alert_severities: sevs })
        }).then(function () { toast("Alert settings saved"); loadSettings(); });
    });

    $("btn-save-email").addEventListener("click", function () {
        fetch(API + "/api/settings", { method: "PUT", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ alert_email_to: $("s-email").value })
        }).then(function () { toast("Email recipient saved"); loadSettings(); });
    });

    $("btn-save-slack").addEventListener("click", function () {
        fetch(API + "/api/settings", { method: "PUT", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ slack_webhook_url: $("s-slack").value })
        }).then(function () { toast("Slack webhook saved"); loadSettings(); });
    });

    /* ================================================================
       CHARTS
       ================================================================ */

    var chartInstances = {};
    function destroyChart(id) { if (chartInstances[id]) { chartInstances[id].destroy(); } }

    function loadCharts() {
        if (typeof Chart === "undefined") return;
        Chart.defaults.color = "#8b8fa3";
        Chart.defaults.borderColor = "#2a2d3a";

        fetch(API + "/api/stats/extended").then(function (r) { return r.json(); }).then(function (d) {
            renderTimeline(d.timeline || []);
            renderMalware(d.malware_families || {});
        });
        fetch(API + "/api/stats").then(function (r) { return r.json(); }).then(function (d) {
            renderSeverity(d.by_severity || {});
        });
    }

    function renderTimeline(data) {
        destroyChart("timeline");
        chartInstances.timeline = new Chart($("chart-timeline"), {
            type: "line",
            data: {
                labels: data.map(function (r) { return r.day ? r.day.substring(5) : ""; }),
                datasets: [{ label: "Indicators / day", data: data.map(function (r) { return r.count; }),
                    borderColor: "#6c7aff", backgroundColor: "rgba(108,122,255,.15)", fill: true, tension: .3, pointRadius: 2 }]
            },
            options: { plugins: { legend: { display: false }, title: { display: true, text: "Indicators over time (30 days)" } },
                       scales: { y: { beginAtZero: true } }, responsive: true, maintainAspectRatio: false }
        });
    }

    function renderSeverity(bySev) {
        destroyChart("severity");
        var labels = ["high", "medium", "low"];
        var colors = ["#f44", "#f90", "#4a4"];
        chartInstances.severity = new Chart($("chart-severity"), {
            type: "doughnut",
            data: { labels: labels, datasets: [{ data: labels.map(function (s) { return bySev[s] || 0; }), backgroundColor: colors }] },
            options: {
                plugins: {
                    title: { display: true, text: "Severity breakdown" },
                    legend: { position: "bottom", labels: { padding: 16 } }
                },
                responsive: true, maintainAspectRatio: false
            }
        });
    }

    function renderMalware(families) {
        destroyChart("malware");
        /* Sort descending by count */
        var sorted = Object.entries(families).sort(function (a, b) { return b[1] - a[1]; }).slice(0, 12);
        var labels = sorted.map(function (e) { return e[0]; });
        var values = sorted.map(function (e) { return e[1]; });
        chartInstances.malware = new Chart($("chart-malware"), {
            type: "bar",
            data: { labels: labels, datasets: [{ label: "Count", data: values,
                backgroundColor: "rgba(255,68,68,.4)", borderColor: "#f44", borderWidth: 1 }] },
            options: {
                indexAxis: "y",
                plugins: { legend: { display: false }, title: { display: true, text: "Top malware families" } },
                scales: { y: { ticks: { autoSkip: false, font: { size: 11 } } } },
                responsive: true, maintainAspectRatio: false
            }
        });
    }

    /* ---- Init ---- */
    loadStats();
    loadIndicators();
    loadCharts();
})();

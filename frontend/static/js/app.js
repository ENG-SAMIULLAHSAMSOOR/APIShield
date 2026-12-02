/* APIShield dashboard. Hash routes keep the app usable without a client framework. */
(() => {
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const COLORS = {
    critical: "#ff4d6a",
    high: "#ff8a3d",
    medium: "#ffc933",
    low: "#3d8bff",
    info: "#8a94a8",
  };
  const DASHBOARD_COLORS = {
    critical: "#ff4d6a",
    high: "#ff8a3d",
    medium: "#ffc933",
    low: "#3d8bff",
    info: "#8a94a8",
  };
  const CLOUD_DEMO = document.documentElement.dataset.cloudDemo === "true";
  const INTERACTIVE_MODE =
    document.documentElement.dataset.interactiveMode === "true";


  const SCAN_DEFAULTS = {timeout: 5, max_requests: 150};
  const SCAN_OPTIONS = {timeout: [2, 5, 10], max_requests: [50, 100, 150]};
  const main = document.getElementById("main");
  const pageTitle = document.getElementById("page-title");
  let pollTimer = null;
  let activityTimer = null;
  let dashboardRequestId = 0;
  let chartId = 0;

  const esc = value => String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
  const cap = value => value ? value[0].toUpperCase() + value.slice(1) : "—";
  const numeric = value => Number.isFinite(Number(value)) ? Number(value) : 0;
  const fmt = value => value ? new Date(value).toLocaleString() : "—";
  const toast = message => {
    const node = document.getElementById("toast");
    node.textContent = message;
    node.classList.add("on");
    setTimeout(() => node.classList.remove("on"), 2600);
  };
  function getScannerOptions() {
    const read = (key, allowed, fallback) => {
      const value = Number(localStorage.getItem(`apishield_${key}`));
      return allowed.includes(value) ? value : fallback;
    };
    return {
      timeout: read("timeout", SCAN_OPTIONS.timeout, SCAN_DEFAULTS.timeout),
      max_requests: read("max_requests", SCAN_OPTIONS.max_requests, SCAN_DEFAULTS.max_requests),
    };
  }

  let authRefreshPromise = null;

  async function refreshSession() {
    if (authRefreshPromise) return authRefreshPromise;

    const refresh = localStorage.getItem("apishield_refresh");
    if (!refresh) return false;

    authRefreshPromise = (async () => {
      try {
        const response = await fetch("/api/auth/refresh", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({refresh_token: refresh}),
        });

        if (!response.ok) {
          if (response.status === 401 &&
              localStorage.getItem("apishield_refresh") === refresh) {
            localStorage.removeItem("apishield_refresh");
            sessionStorage.removeItem("apishield_access");
          }
          return false;
        }

        const tokens = await response.json();

        if (!tokens.access_token || !tokens.refresh_token) {
          return false;
        }

        if (localStorage.getItem("apishield_refresh") !== refresh) {
          return false;
        }

        sessionStorage.setItem("apishield_access", tokens.access_token);
        localStorage.setItem("apishield_refresh", tokens.refresh_token);

        return true;
      } catch {
        return false;
      }
    })();

    try {
      return await authRefreshPromise;
    } finally {
      authRefreshPromise = null;
    }
  }

  async function api(path, options = {}, raw = false) {
    if (CLOUD_DEMO &&
        !(INTERACTIVE_MODE && path === "/lab-scans" &&
          (options.method || "GET").toUpperCase() === "POST") &&
        !["GET", "HEAD"].includes((options.method || "GET").toUpperCase())) {
      throw new Error("Public demo is read-only. Live scanning requires the local research edition.");
    }
    const headers = {...(options.headers || {})};
    const key = sessionStorage.getItem("apishield_key");
    if (key) headers["X-API-Key"] = key;
    const access = sessionStorage.getItem("apishield_access");
    if (access) headers["Authorization"] = `Bearer ${access}`;
    if (options.body) headers["Content-Type"] = "application/json";
    let response;
    try {
      response = await fetch("/api" + path, {...options, headers});
    } catch {
      throw new Error("Cannot reach APIShield. Check that the server is running.");
    }
    if (response.status === 401) {
      if (!options._authRetry) {
        const currentAccess = sessionStorage.getItem("apishield_access");

        if (currentAccess && currentAccess !== access) {
          return api(path, {...options, _authRetry: true}, raw);
        }

        if (await refreshSession()) {
          return api(path, {...options, _authRetry: true}, raw);
        }
      }
      throw new Error("Authentication required.");
    }

    if (!response.ok) {
      let message = `Request failed (${response.status})`;
      try {
        const body = await response.json();
        message = typeof body.detail === "string" ? body.detail : (body.detail?.[0]?.msg || message);
      } catch {}
      throw new Error(message);
    }
    if (response.status === 204) return null;
    return raw ? response : response.json();
  }

  async function download(path, filename) {
    try {
      const response = await api(path, {}, true);
      const objectUrl = URL.createObjectURL(await response.blob());
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = filename;
      anchor.click();
      URL.revokeObjectURL(objectUrl);
    } catch (error) {
      toast(error.message);
    }
  }

  const loading = message => `<div class="state" role="status"><span class="spinner" aria-hidden="true"></span><span>${esc(message)}</span></div>`;
  const errorBox = message => `<div class="error" role="alert">${esc(message)}</div>`;
  const badge = severity => `<span class="badge sev-${esc(severity)}">${esc(cap(severity))}</span>`;
  const countFindings = counts => SEVERITIES.reduce((sum, severity) => sum + numeric(counts?.[severity]), 0);
  const setWidths = root => root.querySelectorAll("[data-w]").forEach(node => {
    node.style.width = `${Math.max(0, Math.min(100, numeric(node.dataset.w)))}%`;
  });

  function sparkline(values, color) {
    const data = values.map(numeric);
    if (data.length < 2) {
      return `<span class="spark-pending" title="At least two completed scans are needed to show a trend">Trend pending</span>`;
    }
    const width = 90, height = 32;
    const maximum = Math.max(...data, 1), minimum = Math.min(...data, 0);
    const points = data.map((value, index) => {
      const x = 2 + index * (width - 4) / (data.length - 1);
      const y = height - 4 - (value - minimum) / ((maximum - minimum) || 1) * (height - 8);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    return `<svg class="spark" viewBox="0 0 ${width} ${height}" aria-hidden="true"><polyline points="${points}" fill="none" stroke="${color}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  }

  function ratingBar(label, value, detail, tone) {
    const percent = Math.max(0, Math.min(100, numeric(value)));
    return `<div class="rating-item"><div class="rating-copy"><span>${esc(label)}</span><strong>${percent}%</strong></div><div class="rating-track" role="img" aria-label="${esc(label)}: ${percent} percent"><span class="rating-fill rating-${esc(tone)}" data-w="${percent}"></span></div><small>${esc(detail)}</small></div>`;
  }

  function gauge(scoreValue, gradeValue) {
    const score = Math.max(0, Math.min(100, numeric(scoreValue)));
    const radius = 66, circumference = 2 * Math.PI * radius;
    const arc = circumference * 0.75;
    const value = arc * score / 100;
    const color = "#a78bfa";
    return `<svg viewBox="0 0 170 170" role="img" aria-label="Security posture grade ${esc(gradeValue)}, score ${score} of 100">
      <circle cx="85" cy="85" r="${radius}" fill="none" stroke="#24243e" stroke-width="12" stroke-linecap="round" stroke-dasharray="${arc.toFixed(1)} ${circumference.toFixed(1)}" transform="rotate(135 85 85)"/>
      <circle cx="85" cy="85" r="${radius}" fill="none" stroke="${color}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${value.toFixed(1)} ${circumference.toFixed(1)}" transform="rotate(135 85 85)"/>
      <text class="gauge-letter" x="85" y="98" text-anchor="middle">${esc(gradeValue)}</text><text x="85" y="120" text-anchor="middle">${score}/100</text></svg>`;
  }

  function donut(counts) {
    const radius = 65;
    const circumference = 2 * Math.PI * radius;
    const total = countFindings(counts);
    let offset = 0;
    const present = SEVERITIES.filter(severity => numeric(counts?.[severity]) > 0);
    const arcs = total ? present.map(severity => {
      const amount = numeric(counts[severity]);
      const length = Math.max(amount / total * circumference - (present.length > 1 ? 3 : 0), 1);
      const start = offset;
      offset += amount / total * circumference;
      return `<circle cx="90" cy="90" r="${radius}" fill="none" stroke="${COLORS[severity]}" stroke-width="22" stroke-dasharray="${length.toFixed(2)} ${(circumference - length).toFixed(2)}" stroke-dashoffset="${(-start).toFixed(2)}" transform="rotate(-90 90 90)"><title>${esc(cap(severity))}: ${amount}</title></circle>`;
    }).join("") : `<circle cx="90" cy="90" r="${radius}" fill="none" stroke="#29304a" stroke-width="22"/>`;
    const legend = SEVERITIES.map(severity => `<div class="legend-row"><i class="dot ${severity}" aria-hidden="true"></i><span>${cap(severity)}</span><b>${numeric(counts?.[severity])}</b></div>`).join("");
    return `<div class="donut-wrap"><svg viewBox="0 0 180 180" role="img" aria-label="Open issues by severity, ${total} findings">${arcs}<text class="donut-center" x="90" y="92" text-anchor="middle">${total}</text><text class="donut-sub" x="90" y="112" text-anchor="middle">open issues</text></svg><div class="donut-legend">${legend}</div></div>`;
  }

  function areaChart(trend, dateLabels) {
    if (!trend.length) return `<div class="chart-empty">No completed scans to plot yet.</div>`;
    const width = 760, height = 250, left = 42, right = 16, top = 14, bottom = 34;
    const points = trend.length === 1 ? [trend[0], trend[0]] : trend;
    const count = points.length, id = ++chartId;
    const order = ["info", "low", "medium", "high", "critical"];
    const maxTotal = Math.max(...points.map(countFindings), 1);
    const maxY = maxTotal <= 4 ? 4 : Math.ceil(maxTotal / 4) * 4;
    const x = index => left + index * (width - left - right) / (count - 1);
    const y = value => top + (height - top - bottom) * (1 - value / maxY);
    let shapes = "", definitions = "";
    for (let tick = 0; tick <= 4; tick += 1) {
      const value = maxY * tick / 4, position = y(value);
      shapes += `<line class="grid-line" x1="${left}" x2="${width - right}" y1="${position}" y2="${position}"/><text class="axis-label" x="${left - 9}" y="${position + 4}" text-anchor="end">${value}</text>`;
    }
    let cumulative = points.map(() => 0);
    order.forEach(severity => {
      const lower = cumulative.slice();
      const upper = cumulative.map((current, index) => current + numeric(points[index][severity]));
      cumulative = upper;
      if (!upper.some((value, index) => value !== lower[index])) return;
      definitions += `<linearGradient id="area-${id}-${severity}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${DASHBOARD_COLORS[severity]}" stop-opacity=".58"/><stop offset="1" stop-color="${DASHBOARD_COLORS[severity]}" stop-opacity=".05"/></linearGradient>`;
      const topPoints = upper.map((value, index) => `${x(index).toFixed(1)},${y(value).toFixed(1)}`);
      const bottomPoints = lower.map((value, index) => `${x(index).toFixed(1)},${y(value).toFixed(1)}`).reverse();
      shapes += `<polygon points="${topPoints.concat(bottomPoints).join(" ")}" fill="url(#area-${id}-${severity})"/><polyline points="${topPoints.join(" ")}" fill="none" stroke="${DASHBOARD_COLORS[severity]}" stroke-width="2"/>`;
    });
    const labelEvery = count > 8 ? 2 : 1;
    points.forEach((scan, index) => {
      if (index % labelEvery === 0 && !(trend.length === 1 && index === 1)) {
        const label = dateLabels.get(numeric(scan.id)) || `#${numeric(scan.id)}`;
        shapes += `<text class="axis-label" x="${x(index)}" y="${height - 8}" text-anchor="middle">${esc(label)}</text>`;
      }
      const summary = `${scan.name || `Scan #${scan.id}`}: ${SEVERITIES.map(key => `${cap(key)} ${numeric(scan[key])}`).join(", ")}`;
      shapes += `<circle cx="${x(index)}" cy="${y(countFindings(scan))}" r="3.5" fill="#f3f0f3" stroke="#c3bbc7" stroke-width="1.5"><title>${esc(summary)}</title></circle>`;
    });
    return `<svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Stacked area chart of finding severity over the last ${trend.length} scans"><defs>${definitions}</defs>${shapes}</svg>`;
  }

  const gradeExplanation = grade => ({
    A: "The weighted finding score is favorable. Review assessment coverage and inconclusive checks before drawing security conclusions.",
    B: "A small weighted severity penalty remains; review the findings and keep monitoring.",
    C: "Several issues need attention. Prioritize confirmed, higher-severity findings.",
    D: "The weighted findings indicate a weak posture. Review the highest-severity findings present.",
    E: "A large weighted penalty remains. Triage confirmed issues and retest after fixes.",
    F: "The weighted findings indicate a poor posture. Prioritize confirmed findings by severity and retest after remediation.",
  })[grade] || "The posture is based on the latest completed scan for each target.";

  const severityColor = severity => COLORS[severity] || COLORS.info;
  const dashboardMenu = label => `<button class="card-menu" type="button" data-dashboard-refresh aria-label="Refresh ${esc(label)}" title="Refresh dashboard data">···</button>`;
  const panelError = message => `<div class="panel-state" role="alert">${errorBox(message)}</div>`;
  const panelEmpty = message => `<div class="panel-state">${esc(message)}</div>`;

  function postureRing(stats) {
    const score = Math.max(0, Math.min(100, numeric(stats.posture)));
    const radius = 46, circumference = 2 * Math.PI * radius;
    const offset = circumference * (1 - score / 100);
    return `<svg class="posture-ring" viewBox="0 0 120 120" role="img" aria-label="Security posture score ${score} percent, grade ${esc(stats.grade)}">
      <defs><linearGradient id="posture-gradient" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#22d3ee"/><stop offset="1" stop-color="#2de2c8"/></linearGradient></defs>
      <circle cx="60" cy="60" r="${radius}" fill="none" stroke="rgba(255,255,255,.1)" stroke-width="8"/>
      <circle cx="60" cy="60" r="${radius}" fill="none" stroke="url(#posture-gradient)" stroke-width="8" stroke-linecap="round" stroke-dasharray="${circumference.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}" transform="rotate(-90 60 60)"/>
      <text class="gauge-percent" x="60" y="58">${score}%</text><text class="gauge-grade" x="60" y="77">GRADE ${esc(stats.grade)}</text></svg>`;
  }

  function riskArc(stats) {
    const risk = stats.risk_level || "none";
    const label = risk === "critical" ? "Critical" : risk === "high" ? "High" : risk === "medium" ? "Medium" : risk === "none" ? "None" : risk === "info" ? "Info" : "Low";
    const value = {critical: 1, high: .75, medium: .5, low: .25, info: .15, none: 0}[risk] || 0;
    const color = severityColor(risk);
    const radius = 47, circumference = 2 * Math.PI * radius, arc = circumference * .72;
    return `<svg class="risk-arc" viewBox="0 0 120 120" role="img" aria-label="Highest open risk: ${label}">
      <circle cx="60" cy="60" r="${radius}" fill="none" stroke="rgba(255,255,255,.1)" stroke-width="8" stroke-dasharray="${arc.toFixed(2)} ${(circumference - arc).toFixed(2)}" transform="rotate(144 60 60)"/>
      <circle cx="60" cy="60" r="${radius}" fill="none" stroke="${color}" stroke-width="8" stroke-linecap="round" stroke-dasharray="${(arc * value).toFixed(2)} ${(circumference - arc * value).toFixed(2)}" transform="rotate(144 60 60)"/>
      <text class="risk-label" x="60" y="65">${label}</text></svg>`;
  }


  /* FINAL LAB IDENTIFICATION */
  function displayLabName(value) {
    const url = String(value || "");
    const names = {
      "http://127.0.0.1:8001": "Vulnerable Lab",
      "http://127.0.0.1:8002": "Fixed Lab",
      "http://127.0.0.1:8003": "JWT Security Lab",
      "http://127.0.0.1:8888": "OWASP crAPI"
    };
    return names[url.replace(/\/$/, "")] || url;
  }

  function attackSurfaceSvg(graph, selectedSeverity = "all") {
    if (!graph?.targets?.length) return panelEmpty("No scanned targets yet. Start an authorized scan to map the attack surface.");
    const matchingLinks = graph.links.filter(link => selectedSeverity === "all" || link.severity === selectedSeverity);
    const targetIds = new Set(matchingLinks.map(link => link.source));
    const categoryIds = new Set(matchingLinks.map(link => link.target));
    const targets = selectedSeverity === "all" ? graph.targets : graph.targets.filter(target => targetIds.has(target.id));
    const categories = selectedSeverity === "all" ? graph.categories : graph.categories.filter(category => categoryIds.has(category.id));
    if (!targets.length || !categories.length) return panelEmpty(`No ${selectedSeverity === "all" ? "" : `${cap(selectedSeverity)} `}category links in the current assessments.`);
    const width = 820;
    const rowGap = 62;
    const height = Math.max(280, (Math.max(targets.length, categories.length) + 1) * rowGap);
    const targetX = 255, categoryX = 585;
    const yFor = (index, count) => height * (index + 1) / (count + 1);
    const targetPositions = new Map(targets.map((target, index) => [target.id, yFor(index, targets.length)]));
    const categoryPositions = new Map(categories.map((category, index) => [category.id, yFor(index, categories.length)]));
    const visibleLink = link => targetPositions.has(link.source) && categoryPositions.has(link.target);
    const paths = matchingLinks.filter(visibleLink).map(link => {
      const startY = targetPositions.get(link.source), endY = categoryPositions.get(link.target);
      const color = severityColor(link.severity);
      const strokeWidth = Math.min(4, 1.4 + numeric(link.count) * .55);
      const description = `${link.count} ${link.severity} finding(s)`;
      return `<path class="graph-link" d="M ${targetX} ${startY} C ${targetX + 120} ${startY}, ${categoryX - 120} ${endY}, ${categoryX} ${endY}" stroke="${color}" stroke-width="${strokeWidth}" filter="url(#surface-glow)"><title>${esc(description)}</title></path>`;
    }).join("");
    const targetNodes = targets.map((target, index) => {
      const y = yFor(index, targets.length);
      const color = severityColor(target.severity);
      const label = displayLabName(target.url).length > 35 ? `${displayLabName(target.url).slice(0, 32)}…` : displayLabName(target.url);
      const details = `${displayLabName(target.url)}; ${numeric(target.findings)} finding(s); ${target.severity ? cap(target.severity) : "No open findings"}`;
      return `<g class="graph-node target" role="img" tabindex="0" aria-label="${esc(details)}"><title>${esc(details)}</title><circle cx="${targetX}" cy="${y}" r="8" stroke="${color}" filter="url(#surface-glow)"/><text class="graph-label" x="${targetX - 18}" y="${y + 4}" text-anchor="end">${esc(label)}</text><text class="graph-small" x="${targetX}" y="${y + 24}" text-anchor="middle">${numeric(target.findings)} open</text></g>`;
    }).join("");
    const categoryNodes = categories.map((category, index) => {
      const y = yFor(index, categories.length);
      const details = `${category.name}; ${numeric(category.findings)} open finding(s); highest severity ${cap(category.severity)}`;
      const label = category.name.length > 30 ? `${category.name.slice(0, 27)}…` : category.name;
      return `<g class="graph-node category" role="img" tabindex="0" aria-label="${esc(details)}"><title>${esc(details)}</title><circle cx="${categoryX}" cy="${y}" r="8" stroke="${severityColor(category.severity)}" filter="url(#surface-glow)"/><text class="graph-label" x="${categoryX + 18}" y="${y + 4}">${esc(category.owasp_id)} · ${esc(({"API1": "Object Authorization", "API2": "Broken Authentication", "API3": "Property Authorization", "API4": "Resource Consumption", "API5": "Function Authorization", "API6": "Sensitive Business Flows", "API7": "Server-Side Request Forgery", "API8": "Security Misconfiguration", "API9": "Inventory Management", "API10": "Unsafe API Consumption"})[String(category.owasp_id).split(':')[0]] || label)}</text><text class="graph-small" x="${categoryX + 18}" y="${y + 20}">${numeric(category.findings)} finding(s)</text></g>`;
    }).join("");
    return `<svg class="attack-graph" viewBox="0 0 ${width} ${height}" role="img" aria-label="Attack surface map connecting scanned targets to OWASP API categories with open findings">
      <defs><filter id="surface-glow" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="3" result="blur"/><feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>
      <text class="graph-small" x="24" y="24">SCANNED TARGETS</text><text class="graph-small" x="${categoryX + 18}" y="24">OWASP API CATEGORIES</text>
      ${paths}${targetNodes}${categoryNodes}</svg>`;
  }

  function smoothPath(points) {
    if (!points.length) return "";
    if (points.length === 1) return `M ${points[0][0]} ${points[0][1]}`;
    let path = `M ${points[0][0]} ${points[0][1]}`;
    for (let index = 0; index < points.length - 1; index += 1) {
      const previous = points[Math.max(0, index - 1)];
      const current = points[index];
      const next = points[index + 1];
      const after = points[Math.min(points.length - 1, index + 2)];
      const cp1x = current[0] + (next[0] - previous[0]) / 6;
      const cp1y = current[1] + (next[1] - previous[1]) / 6;
      const cp2x = next[0] - (after[0] - current[0]) / 6;
      const cp2y = next[1] - (after[1] - current[1]) / 6;
      path += ` C ${cp1x} ${cp1y}, ${cp2x} ${cp2y}, ${next[0]} ${next[1]}`;
    }
    return path;
  }

  function findingsOverTime(stats, scans) {
    const trend = stats.trend || [];
    if (!trend.length) return panelEmpty("Complete a scan to see confirmed and possible findings over time.");
    const width = 760, height = 220, left = 42, right = 18, top = 14, bottom = 32;
    const points = trend.length === 1 ? [trend[0], trend[0]] : trend;
    const maxY = Math.max(4, Math.ceil(Math.max(...points.map(point => numeric(point.open_findings)), 1) / 4) * 4);
    const x = index => left + index * (width - left - right) / (points.length - 1);
    const y = value => top + (height - top - bottom) * (1 - value / maxY);
    const dateLabels = new Map(scans.map(scan => [numeric(scan.id), scan.created_at ? new Date(scan.created_at).toLocaleDateString(undefined, {month: "short", day: "numeric"}) : `#${scan.id}`]));
    let grid = "";
    for (let tick = 0; tick <= 4; tick += 1) {
      const value = maxY * tick / 4;
      const position = y(value);
      grid += `<line class="grid-line" x1="${left}" x2="${width - right}" y1="${position}" y2="${position}"/><text class="axis-label" x="${left - 8}" y="${position + 3}" text-anchor="end">${value}</text>`;
    }
    const series = [
      {key: "confirmed", color: "#2de2c8", gradient: "confirmed-fill"},
      {key: "possible", color: "#a78bfa", gradient: "possible-fill"},
    ];
    let layers = "";
    for (const item of series) {
      const values = points.map(point => item.key === "confirmed"
        ? numeric(point.confirmed)
        : Math.max(0, numeric(point.open_findings) - numeric(point.confirmed)));
      const linePoints = values.map((value, index) => [x(index), y(value)]);
      const line = smoothPath(linePoints);
      const area = `${line} L ${x(points.length - 1)} ${height - bottom} L ${x(0)} ${height - bottom} Z`;
      layers += `<path d="${area}" fill="url(#${item.gradient})"/><path d="${line}" fill="none" stroke="${item.color}" stroke-width="2.4"/>`;
      linePoints.forEach((point, index) => {
        layers += `<circle cx="${point[0]}" cy="${point[1]}" r="3" fill="${item.color}"><title>${cap(item.key)}: ${values[index]}</title></circle>`;
      });
    }
    const labelEvery = points.length > 8 ? 2 : 1;
    let labels = "";
    points.forEach((point, index) => {
      if (index % labelEvery === 0) labels += `<text class="axis-label" x="${x(index)}" y="${height - 8}" text-anchor="middle">${esc(dateLabels.get(numeric(point.id)) || `#${point.id}`)}</text>`;
    });
    return `<svg class="chart-area" viewBox="0 0 ${width} ${height}" role="img" aria-label="Confirmed and possible finding counts over ${trend.length} completed scans">
      <defs><linearGradient id="confirmed-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2de2c8" stop-opacity=".36"/><stop offset="1" stop-color="#2de2c8" stop-opacity=".02"/></linearGradient><linearGradient id="possible-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#a78bfa" stop-opacity=".32"/><stop offset="1" stop-color="#a78bfa" stop-opacity=".02"/></linearGradient></defs>${grid}${layers}${labels}</svg>`;
  }

  function liveStreamMarkup(events) {
    if (!events.length) return panelEmpty("No scan or finding events yet. New activity will appear here.");
    return events.map(event => {
      const severity = SEVERITIES.includes(event.severity) ? event.severity : "info";
      const prefix = event.kind === "scan" ? "SCAN" : cap(severity).toUpperCase();
      const prefixClass = event.kind === "scan" ? "scan" : severity;
      const date = event.time ? fmt(event.time) : "Time unavailable";
      return `<article class="stream-event"><span class="stream-prefix ${prefixClass}">${prefix}</span><div class="stream-copy"><strong>${esc(event.title)}</strong><small><code>${esc(event.target)}</code> · <time datetime="${esc(event.time || "")}">${esc(date)}</time></small></div></article>`;
    }).join("");
  }

  function dashboardPanel(title, eyebrow, content, id = "") {
    const target = id ? ` id="${esc(id)}"` : "";
    return `<section class="card dashboard-panel"${target}><div class="dashboard-panel-heading"><div><span class="section-mark">${esc(eyebrow)}</span><h2>${esc(title)}</h2></div>${dashboardMenu(title)}</div>${content}</section>`;
  }

  async function viewDashboard() {
    main.innerHTML = loading("Loading security overview…");
    const [stats, recentScans] = await Promise.all([api("/stats"), api("/scans?limit=8")]);
    if (!stats.total_scans) {
      main.innerHTML = `<section class="card empty-state"><span class="section-mark">01 / OVERVIEW</span><h2>No assessments yet</h2><p>Run a scan against the local lab to populate the dashboard with measured findings.</p><a class="btn" href="#scan">Start first scan</a></section>`;
      return;
    }
    const history = stats.trend || [];
    const maxIssue = Math.max(...(stats.top_issues || []).map(issue => numeric(issue.count)), 1);
    const severity = stats.severity || {};
    const topIssues = stats.top_issues || [];
    const targets = stats.vulnerable_targets || [];
    const categories = stats.owasp || [];
    const testedCategories = categories.filter(category => category.tested).length;
    const coverage = categories.length ? Math.round(testedCategories / categories.length * 100) : 0;
    const dateLabels = new Map(recentScans.filter(scan => scan.created_at).map(scan => [
      numeric(scan.id), new Date(scan.created_at).toLocaleDateString(undefined, {month: "short", day: "numeric"}),
    ]));
    const kpis = [
      ["Total scans", numeric(stats.total_scans), `${numeric(stats.running)} in progress`, sparkline(history.map(scan => scan.id), "#4f8dff"), ""],
      ["Critical risks", numeric(stats.critical_risks), "Open · latest scan per target", sparkline(history.map(scan => scan.critical), COLORS.critical), ""],
      ["High risks", numeric(stats.high_risks), "Open · latest scan per target", sparkline(history.map(scan => scan.high), COLORS.high), ""],
      ["Medium risks", numeric(severity.medium), "Open · latest scan per target", sparkline(history.map(scan => scan.medium), COLORS.medium), ""],
      ["Low risks", numeric(severity.low), "Open · latest scan per target", sparkline(history.map(scan => scan.low), COLORS.low), ""],
      ["APIs without findings", `${numeric(stats.secure_apis)}<small>/${numeric(stats.targets)}</small>`, "No findings in latest completed scan; not proof of security", sparkline(history.map(scan => scan.targets), "#55d6a4"), ""],
    ];
    main.innerHTML = `
      <div class="grid kpis">${kpis.map(([label, value, note, spark, tone]) => `<article class="card kpi"><span class="kpi-label">${esc(label)}</span><strong class="kpi-value ${tone}">${value}</strong><span class="kpi-note">${note}</span>${spark}</article>`).join("")}</div>
      <div class="grid charts-row">
        <section class="card chart-card"><div class="section-heading"><div><span class="section-mark">01 / TREND</span><h2>Severity trend</h2></div><span class="quiet">Last ${history.length} completed scans</span></div>${areaChart(history, dateLabels)}<div class="legend">${SEVERITIES.map(severityName => `<span><i class="dot ${severityName}" aria-hidden="true"></i>${cap(severityName)}</span>`).join("")}</div></section>
        <section class="card chart-card"><div class="section-heading"><div><span class="section-mark">02 / EXPOSURE</span><h2>Risk distribution</h2></div><span class="quiet">Latest scan per target</span></div>${donut(severity)}</section>
      </div>
      <div class="grid insight-row">
        <section class="card"><div class="section-heading"><div><span class="section-mark">03 / POSTURE</span><h2>Security posture</h2></div></div><div class="gauge-wrap">${gauge(stats.posture, stats.grade)}<div class="gauge-note"><b>Why grade ${esc(stats.grade)}?</b><p>${esc(gradeExplanation(stats.grade))}</p></div></div><p class="grade-scale"><span>A 90–100</span><span>B 80–89</span><span>C 70–79</span><span>D 60–69</span><span>E 50–59</span><span>F below 50</span></p><p class="formula-note">Finding-based score = max(0, 100 − 2 × weighted findings). This score does not measure complete security coverage.</p></section>
        <section class="card"><div class="section-heading"><div><span class="section-mark">04 / PATTERNS</span><h2>Most common issues</h2></div></div>${stats.top_issues?.length ? stats.top_issues.map(issue => `<div class="hbar"><div class="bar-label"><span>${esc(issue.title)}</span><b>${numeric(issue.count)}</b></div><div class="track" role="img" aria-label="${esc(issue.title)}: ${numeric(issue.count)} findings"><div class="fill" data-w="${(numeric(issue.count) / maxIssue * 100).toFixed(1)}"></div></div></div>`).join("") : `<p class="quiet empty-inline">No current findings for the tested targets.</p>`}</section>
        <section class="card"><div class="section-heading"><div><span class="section-mark">05 / TARGETS</span><h2>Most vulnerable targets</h2></div></div>${stats.vulnerable_targets?.length ? stats.vulnerable_targets.map(target => `<a class="target-card" href="#results-${numeric(target.scan_id)}"><span class="target-url">${esc(target.url)}</span><span class="target-meta">${numeric(target.findings)} finding(s) <span aria-hidden="true">·</span> posture ${numeric(target.score)}/100</span>${badge(target.risk_level)}</a>`).join("") : `<p class="quiet empty-inline">No completed target scans yet.</p>`}</section>
      </div>
      <section class="card coverage-card"><div class="section-heading"><div><span class="section-mark">06 / COVERAGE</span><h2>OWASP API Security Top 10 <small>2023 coverage</small></h2></div><div class="coverage-legend"><span><i class="status-swatch hot"></i>Open findings</span><span><i class="status-swatch clean"></i>Tested, clean</span><span><i class="status-swatch untested"></i>Not tested</span></div></div><div class="owasp-grid">${(stats.owasp || []).map(category => {
        const state = !category.tested ? "untested" : numeric(category.count) ? "hot" : "clean";
        const status = state === "untested" ? "Not tested" : state === "clean" ? "Tested, no open findings" : `${numeric(category.count)} open finding(s)`;
        return `<article class="owasp-tile ${state}" title="${esc(category.name)} — ${status}" aria-label="${esc(category.id)} ${esc(category.name)}: ${status}"><strong>${esc(category.id)}</strong><span class="tile-count">${category.tested ? numeric(category.count) : "—"}</span><small>${esc(category.name)}</small><span class="tile-status">${status}</span></article>`;
      }).join("")}</div></section>
      <section class="card activity-card"><div class="section-heading"><div><span class="section-mark">07 / ACTIVITY</span><h2>Recent scan activity</h2></div><a class="text-link" href="#reports">View all reports <span aria-hidden="true">→</span></a></div>
      ${recentScans.length ? `<div class="activity-table-wrap"><table class="activity-table" aria-label="Recent scan activity"><thead><tr><th>Assessment</th><th>Status</th><th>Findings</th><th>Risk</th><th>Date</th></tr></thead><tbody>${recentScans.map(scan => `<tr><td><a href="#results-${numeric(scan.id)}">${esc(scan.name)}</a><span class="target-url">${esc(scan.target_url)}</span></td><td><span class="status ${esc(scan.status)}">${esc(cap(scan.status))}</span></td><td>${countFindings(scan.counts)}</td><td>${scan.status === "completed" ? badge(scan.risk_level) : "—"}</td><td>${esc(fmt(scan.created_at))}</td></tr>`).join("")}</tbody></table></div>` : `<p class="quiet empty-inline">No scan activity yet.</p>`}</section>`;
    setWidths(main);
    return;
    const categoryRows = categories.map(category => {
      const count = numeric(category.count);
      const state = !category.tested ? "untested" : count ? "open" : "clean";
      const width = category.tested
        ? (count ? Math.max(12, count / Math.max(...categories.map(item => numeric(item.count)), 1) * 100) : 0)
        : 0;
      const status = !category.tested ? "Not covered" : count ? `${count} finding(s)` : "No mapped findings";
      return `<div class="coverage-row ${state}"><span class="coverage-code">${esc(category.id)}</span><span class="coverage-name" title="${esc(category.name)}">${esc(category.name)}</span><span class="coverage-track" role="img" aria-label="${esc(category.id)}: ${status}"><span class="coverage-fill" data-w="${width.toFixed(1)}"></span></span><strong>${category.tested ? count : "—"}</strong></div>`;
    }).join("");
    const targetRows = targets.length ? targets.map(target => `
      <a class="dashboard-target" href="#results-${numeric(target.scan_id)}">
        <span class="dashboard-target-heading"><span class="target-url">${esc(target.url)}</span>${badge(target.risk_level)}</span>
        <span class="dashboard-target-meta">${numeric(target.findings)} finding(s)<span class="target-separator" aria-hidden="true">·</span>Posture ${numeric(target.score)}/100</span>
        <span class="target-score-track"><span data-w="${numeric(target.score)}"></span></span>
      </a>`).join("") : `<p class="quiet empty-inline">No completed target scans yet.</p>`;
    main.innerHTML = `
      <div class="dashboard-view">
        <div class="dashboard-toolbar">
          <div><span class="section-mark">SECURITY OPERATIONS CENTER</span><p>Live API risk telemetry · ${numeric(stats.running)} active assessment(s)</p></div>
          <a class="btn dashboard-scan-link" href="#scan">＋ <span>New scan</span></a>
        </div>
        <div class="grid dashboard-kpis" aria-label="Security metrics">
          <article class="card dashboard-kpi"><span class="dashboard-kpi-label">Total scans</span><strong class="dashboard-kpi-value">${numeric(stats.total_scans)}</strong><span class="dashboard-kpi-note">${numeric(stats.running)} in progress</span>${sparkline(history.map(scan => scan.id), "#60a5fa")}</article>
          <article class="card dashboard-kpi"><span class="dashboard-kpi-label">Critical</span><strong class="dashboard-kpi-value sev-critical-text">${numeric(severity.critical)}</strong><span class="dashboard-kpi-note">Latest scan per target</span>${sparkline(history.map(scan => scan.critical), DASHBOARD_COLORS.critical)}</article>
          <article class="card dashboard-kpi"><span class="dashboard-kpi-label">High</span><strong class="dashboard-kpi-value sev-high-text">${numeric(severity.high)}</strong><span class="dashboard-kpi-note">Latest scan per target</span>${sparkline(history.map(scan => scan.high), DASHBOARD_COLORS.high)}</article>
          <article class="card dashboard-kpi"><span class="dashboard-kpi-label">Medium</span><strong class="dashboard-kpi-value sev-medium-text">${numeric(severity.medium)}</strong><span class="dashboard-kpi-note">Latest scan per target</span>${sparkline(history.map(scan => scan.medium), DASHBOARD_COLORS.medium)}</article>
          <article class="card dashboard-kpi"><span class="dashboard-kpi-label">Low</span><strong class="dashboard-kpi-value sev-low-text">${numeric(severity.low)}</strong><span class="dashboard-kpi-note">Latest scan per target</span>${sparkline(history.map(scan => scan.low), DASHBOARD_COLORS.low)}</article>
          <article class="card dashboard-kpi"><span class="dashboard-kpi-label">Targets</span><strong class="dashboard-kpi-value">${numeric(stats.targets)}</strong><span class="dashboard-kpi-note">${numeric(stats.secure_apis)} with no findings</span>${sparkline(history.map(scan => scan.targets), "#a78bfa")}</article>
        </div>
        <div class="grid dashboard-live-row">
          <section class="card dashboard-panel trend-panel">
            <div class="section-heading"><div><span class="section-mark">HISTORICAL TELEMETRY</span><h2>Severity trend</h2></div><span class="quiet">Last ${history.length} completed scans</span></div>
            ${areaChart(history, dateLabels)}
            <div class="legend">${SEVERITIES.map(sev => `<span><i class="dot ${sev}" aria-hidden="true"></i>${cap(sev)}</span>`).join("")}</div>
          </section>
          <section class="card dashboard-panel feed-panel">
            <div class="section-heading"><div><span class="section-mark">RECENT ACTIVITY</span><h2>Latest assessments</h2></div><a class="text-link" href="#reports">View all</a></div>
            <div class="dashboard-activity-list">${recentScans.length ? recentScans.slice(0, 6).map(scan => `<a class="dashboard-activity-row" href="#results-${numeric(scan.id)}"><span class="activity-scan-icon" aria-hidden="true">›</span><span class="activity-scan-main"><strong>${esc(scan.name)}</strong><small>${esc(scan.target_url)} · ${esc(fmt(scan.created_at))}</small></span><span class="activity-scan-count">${countFindings(scan.counts)}</span><span class="status ${esc(scan.status)}">${esc(cap(scan.status))}</span></a>`).join("") : `<p class="quiet empty-inline">No scan activity yet.</p>`}</div>
          </section>
        </div>
        <div class="grid dashboard-detail-row">
          <section class="card dashboard-panel posture-panel">
            <div class="section-heading"><div><span class="section-mark">POSTURE ANALYSIS</span><h2>Security risk score</h2></div></div>
            <div class="dashboard-posture"><div class="gauge-wrap">${gauge(stats.posture, stats.grade)}</div><div class="gauge-note"><b>Grade ${esc(stats.grade)}</b><p>${esc(gradeExplanation(stats.grade))}</p><small>Weighted score based on current findings.</small></div></div>
            <div class="rating-pair">${ratingBar("OWASP check coverage", coverage, `${testedCategories} of ${categories.length} categories tested`, "blue")}<div class="rating-item"><div class="rating-copy"><span>Targets with no findings</span><strong>${numeric(stats.secure_apis)} / ${numeric(stats.targets)}</strong></div><div class="rating-track" role="img" aria-label="${numeric(stats.secure_apis)} of ${numeric(stats.targets)} targets have no findings"><span class="rating-fill rating-green" data-w="${numeric(stats.targets) ? numeric(stats.secure_apis) / numeric(stats.targets) * 100 : 0}"></span></div><small>Latest completed scan per target</small></div></div>
            <p class="grade-scale"><span>A 90–100</span><span>B 80–89</span><span>C 70–79</span><span>D 60–69</span><span>E 50–59</span><span>F below 50</span></p>
          </section>
          <section class="card dashboard-panel coverage-panel"><div class="section-heading"><div><span class="section-mark">OWASP API TOP 10</span><h2>Category coverage</h2></div><a class="text-link" href="#findings">Review findings</a></div>
            <div class="coverage-list">${categoryRows || `<p class="quiet empty-inline">OWASP category data is unavailable.</p>`}</div>
            <p class="coverage-caption">Coverage: ${testedCategories} of ${categories.length} API categories have scanner checks.</p>
          </section>
        </div>
        <div class="grid dashboard-detail-row">
          <section class="card dashboard-panel issue-panel"><div class="section-heading"><div><span class="section-mark">RECURRING FINDINGS</span><h2>Most common issues</h2></div></div>
            ${topIssues.length ? topIssues.map(issue => `<div class="dashboard-bar"><div class="bar-label"><span>${esc(issue.title)}</span><b>${numeric(issue.count)}</b></div><div class="track" role="img" aria-label="${esc(issue.title)}: ${numeric(issue.count)} findings"><div class="fill dashboard-fill" data-w="${(numeric(issue.count) / maxIssue * 100).toFixed(1)}"></div></div></div>`).join("") : `<p class="quiet empty-inline">No current findings for the tested targets.</p>`}
          </section>
          <section class="card dashboard-panel target-panel"><div class="section-heading"><div><span class="section-mark">TARGET EXPOSURE</span><h2>Vulnerable targets</h2></div><a class="text-link" href="#reports">View reports</a></div>
            ${targetRows}
          </section>
        </div>
        <section class="card dashboard-panel activity-table-card">
          <div class="section-heading"><div><span class="section-mark">ASSESSMENT LOG</span><h2>Recent scan activity</h2></div><a class="text-link" href="#reports">Full history</a></div>
          ${recentScans.length ? `<div class="activity-table-wrap"><table class="activity-table" aria-label="Recent scan activity"><thead><tr><th>Assessment</th><th>Status</th><th>Findings</th><th>Risk</th><th>Date</th></tr></thead><tbody>${recentScans.slice(0, 8).map(scan => `<tr><td><a href="#results-${numeric(scan.id)}">${esc(scan.name)}</a><span class="target-url">${esc(scan.target_url)}</span></td><td><span class="status ${esc(scan.status)}">${esc(cap(scan.status))}</span></td><td>${countFindings(scan.counts)}</td><td>${scan.status === "completed" ? badge(scan.risk_level) : "—"}</td><td>${esc(fmt(scan.created_at))}</td></tr>`).join("")}</tbody></table></div>` : `<p class="quiet empty-inline">No scan activity yet.</p>`}
        </section>
        <p class="dashboard-footnote">Metrics use APIShield assessment data only. Network intrusion, GeoIP, and external threat-intelligence feeds are not configured.</p>
      </div>`;
    setWidths(main);
  }

  async function renderNetFortressDashboard() {
    const requestId = ++dashboardRequestId;
    clearInterval(activityTimer);
    activityTimer = null;
    main.innerHTML = loading("Loading dashboard data…");
    const [statsResult, scansResult, graphResult, activityResult] = await Promise.allSettled([
      api("/stats"),
      api("/scans?limit=100"),
      api("/graph"),
      api("/activity"),
    ]);
    if (requestId !== dashboardRequestId || (location.hash && location.hash !== "#dashboard")) return;

    const stats = statsResult.status === "fulfilled" ? statsResult.value : null;
    const scans = scansResult.status === "fulfilled" ? scansResult.value : null;
    const graphData = graphResult.status === "fulfilled" ? graphResult.value : null;
    const events = activityResult.status === "fulfilled" ? activityResult.value : null;
    const statsError = statsResult.status === "rejected" ? statsResult.reason.message : "";
    const scansError = scansResult.status === "rejected" ? scansResult.reason.message : "";
    const graphError = graphResult.status === "rejected" ? graphResult.reason.message : "";
    const activityError = activityResult.status === "rejected" ? activityResult.reason.message : "";
    const history = stats?.trend || [];
    const severity = stats?.severity || {};
    const kpis = [
      ["Total scans", numeric(stats?.total_scans), `${numeric(stats?.running)} in progress`, "#22d3ee", "", history.map(scan => scan.id)],
      ["Critical", numeric(severity.critical), "Open · latest per target", COLORS.critical, "critical", history.map(scan => scan.critical)],
      ["High", numeric(severity.high), "Open · latest per target", COLORS.high, "high", history.map(scan => scan.high)],
      ["Medium", numeric(severity.medium), "Open · latest per target", COLORS.medium, "medium", history.map(scan => scan.medium)],
      ["Low", numeric(severity.low), "Open · latest per target", COLORS.low, "low", history.map(scan => scan.low)],
      ["APIs without findings", `${numeric(stats?.secure_apis)}<small>/${numeric(stats?.targets)}</small>`, "No findings; not proof of security", "#2de2c8", "", history.map(scan => scan.targets)],
    ];
    const kpiContent = statsError
      ? kpis.map(([label]) => `<article class="card kpi dashboard-kpi"><span class="kpi-label">${esc(label)}</span>${errorBox(statsError)}</article>`).join("")
      : kpis.map(([label, value, note, color, tone, values]) => `<article class="card kpi dashboard-kpi"><span class="kpi-label">${esc(label)}</span><strong class="kpi-value ${tone ? `risk-${tone}` : ""}">${value}</strong><span class="kpi-note">${esc(note)}</span>${sparkline(values, color)}</article>`).join("");
    const graphFilter = `<select id="graph-filter" aria-label="Filter attack surface by severity"><option value="all">All severities</option>${SEVERITIES.map(item => `<option value="${item}">${cap(item)}</option>`).join("")}</select>`;
    const graphContent = graphError
      ? panelError(graphError)
      : `<div class="graph-controls">${graphFilter}${dashboardMenu("Attack Surface Map")}</div><div id="attack-surface-map" class="graph-wrap">${attackSurfaceSvg(graphData)}</div><div class="graph-legend"><span class="critical"><i></i>Critical</span><span class="high"><i></i>High</span><span class="medium"><i></i>Medium</span><span class="low"><i></i>Low</span></div>`;
    const postureContent = statsError
      ? panelError(statsError)
      : !numeric(stats?.total_scans)
      ? panelEmpty("Not assessed: complete a scan to calculate security posture.")
      : `<div class="gauge-content">${postureRing(stats)}<div class="risk-copy"><strong>Grade ${esc(stats.grade)}</strong><p>${esc(gradeExplanation(stats.grade))}</p></div></div>`;
    const riskName = stats?.risk_level === "critical" ? "Critical" : stats?.risk_level === "high" ? "High" : stats?.risk_level === "medium" ? "Medium" : stats?.risk_level === "low" ? "Low" : stats?.risk_level === "info" ? "Info" : "None";
    const riskText = numeric(stats?.open_findings) ? `${numeric(stats.open_findings)} current finding(s) across the latest completed scan per target.` : "No open findings in the latest completed scans.";
    const riskContent = statsError
      ? panelError(statsError)
      : `<div class="gauge-content">${riskArc(stats)}<div class="risk-copy"><strong>${riskName} risk</strong><p>${esc(riskText)}</p></div></div>`;
    const streamContent = activityError
      ? panelError(activityError)
      : `<div id="live-stream" class="stream-list" aria-live="polite">${liveStreamMarkup(events || [])}</div>`;
    const timeContent = statsError
      ? panelError(statsError)
      : `<div class="chart-legend"><span><i></i>Confirmed</span><span><i class="possible-key"></i>Possible</span></div>${findingsOverTime(stats, scans || [])}`;
    const categories = stats?.owasp || [];
    const categoryContent = statsError
      ? panelError(statsError)
      : categories.length
        ? `<div class="owasp-grid">${categories.map(category => {
          const tested = Boolean(stats.total_scans) && category.tested;
          const count = numeric(category.count);
          const state = !tested ? "untested" : count ? "hot" : "clean";
          const status = !stats.total_scans ? "Not assessed" : !category.tested ? "Not covered" : count ? `${count} finding(s)` : "No mapped findings";
          return `<article class="owasp-tile ${state}" title="${esc(category.name)} — ${esc(status)}" aria-label="${esc(category.id)} ${esc(category.name)}: ${esc(status)}"><strong>${esc(category.id)}</strong><span class="tile-count">${tested ? count : "—"}</span><small>${esc(category.name)}</small><span class="tile-status">${esc(status)}</span></article>`;
        }).join("")}</div>`
        : panelEmpty("OWASP coverage is unavailable.");
    const tableContent = scansError
      ? panelError(scansError)
      : scans?.length
        ? `<div class="activity-table-wrap"><table class="activity-table" aria-label="Recent scan activity"><thead><tr><th>Assessment</th><th>Status</th><th>Findings</th><th>Risk</th><th>Date</th></tr></thead><tbody>${scans.slice(0, 8).map(scan => `<tr><td><a href="#results-${numeric(scan.id)}">${esc(scan.name)}</a><span class="target-url">${esc(scan.target_url)}</span></td><td><span class="status ${esc(scan.status)}">${esc(cap(scan.status))}</span></td><td>${countFindings(scan.counts)}</td><td>${scan.status === "completed" ? badge(scan.risk_level) : "—"}</td><td>${esc(fmt(scan.created_at))}</td></tr>`).join("")}</tbody></table></div>`
        : panelEmpty("No scan activity yet.");

    main.innerHTML = `
      <div class="dashboard-view">
        <div class="grid dashboard-kpis" aria-label="Security overview metrics">${kpiContent}</div>
        <div class="dashboard-hero-grid">
          <section class="card dashboard-panel map-card"><div class="dashboard-panel-heading"><div><span class="section-mark">ATTACK SURFACE</span><h2>Attack Surface Map</h2></div>${graphError ? dashboardMenu("Attack Surface Map") : ""}</div>${graphContent}</section>
          <div class="dashboard-side-stack">
            ${dashboardPanel("Security Posture", "POSTURE", postureContent, "posture-card")}
            ${dashboardPanel("Risk Level", "CURRENT EXPOSURE", riskContent, "risk-card")}
          </div>
        </div>
        <div class="dashboard-lower-grid">
          ${dashboardPanel("Live Findings Stream", "LIVE ACTIVITY · REFRESHES EVERY 5 SECONDS", streamContent, "live-stream-card")}
          ${dashboardPanel("Findings Over Time", "CONFIRMED VS POSSIBLE", timeContent, "findings-time-card")}
        </div>
        ${dashboardPanel("OWASP API Top 10", "SCANNER COVERAGE", categoryContent, "dashboard-owasp")}
        ${dashboardPanel("Recent scan activity", "ASSESSMENT HISTORY", tableContent, "dashboard-activity")}
      </div>`;
    setWidths(main);
    if (!graphError) {
      const filter = document.getElementById("graph-filter");
      const graphContainer = document.getElementById("attack-surface-map");
      filter.addEventListener("change", () => {
        graphContainer.innerHTML = attackSurfaceSvg(graphData, filter.value);
      });
    }
    main.querySelectorAll("[data-dashboard-refresh]").forEach(button => button.addEventListener("click", route));

    let activityInFlight = false;
    activityTimer = setInterval(async () => {
      if (document.hidden || location.hash !== "#dashboard" || activityInFlight) return;
      activityInFlight = true;
      const stream = document.getElementById("live-stream");
      try {
        const latest = await api("/activity");
        if (location.hash === "#dashboard" && stream && stream.isConnected) stream.innerHTML = liveStreamMarkup(latest);
      } catch (error) {
        if (location.hash === "#dashboard" && stream && stream.isConnected) stream.innerHTML = panelError(error.message);
      } finally {
        activityInFlight = false;
      }
    }, 5000);
  }


  function configureInteractiveScanner() {
    const get = id => document.getElementById(id);
    const form = get("scan-form");
    const target = get("f-url");
    const go = get("f-go");
    const error = get("form-err");

    let mode = "vulnerable";

    const notice = document.createElement("p");
    notice.className = "form-hint";
    notice.textContent =
      "Interactive laboratory edition: select an authorized built-in laboratory. " +
      "Test credentials and security limits are managed by the server. " +
      "External targets, custom credentials, JWT lab, ZAP and rate-limit testing are unavailable.";

    form.prepend(notice);

    target.readOnly = true;

    const managedFields = [
      "f-name",
      "f-u1", "f-p1", "f-u2", "f-p2",
      "f-admin-user", "f-admin-pass",
      "f-ownership", "f-identity",
      "f-admin-path", "f-properties", "f-zap"
    ];

    managedFields.forEach(id => {
      const field = get(id);
      if (field) {
        field.disabled = true;
        field.title = "Managed by laboratory security policy";
      }
    });

    function selectLab(selected) {
      mode = selected;

      target.value = `http://${mode}.laboratory.invalid`;

      get("f-name").value =
        mode === "vulnerable"
          ? "Vulnerable API Assessment"
          : "Fixed API Assessment";

      get("f-auth").checked = false;

      get("f-u1").value = "Server-managed test account 1";
      get("f-u2").value = "Server-managed test account 2";
      get("f-p1").value = "";
      get("f-p2").value = "";

      get("f-ownership").checked = true;
      get("f-properties").value = "password_hash, ssn";

      main.querySelectorAll("[data-preset]").forEach(button => {
        const active =
          button.dataset.preset ===
          (mode === "vulnerable" ? "8001" : "8002");

        button.setAttribute("aria-pressed", String(active));
      });
    }

    main.querySelectorAll("[data-preset]").forEach(button => {
      const preset = button.dataset.preset;

      if (preset === "8003") {
        button.disabled = true;
        button.textContent = "JWT lab - Local edition only";
        return;
      }

      button.textContent =
        preset === "8001"
          ? "Vulnerable API Laboratory"
          : "Fixed API Laboratory";

      button.addEventListener("click", () => {
        selectLab(preset === "8001" ? "vulnerable" : "fixed");
      });
    });

    main.querySelectorAll(".scanner-badge").forEach(badge => {
      if (badge.textContent.includes("Loopback")) {
        badge.textContent = "Controlled laboratory";
      }
    });

    main.querySelectorAll("li").forEach(item => {
      if (item.textContent.trim() === "Rate limiting") {
        item.textContent = "Rate limiting - Disabled in this edition";
      }
    });

    get("scanner-budget").textContent = "60";

    selectLab("vulnerable");

    async function refreshSummary() {
      try {
        const scans = await api("/scans?limit=1");
        const latest = scans[0];

        if (!form.isConnected) return;

        get("scanner-last-scan").textContent =
          latest ? `#${latest.id} ${latest.name}` : "No scans yet";

        get("scanner-last-status").textContent =
          latest ? cap(latest.status) : "Not assessed";

        get("scanner-requests-made").textContent =
          latest ? String(numeric(latest.requests_made)) : "0";

        get("scanner-last-risk").textContent =
          !latest || latest.status !== "completed"
            ? "Not assessed"
            : latest.risk_level === "none"
              ? "No findings"
              : cap(latest.risk_level);

      } catch (err) {
        if (form.isConnected) {
          get("scanner-summary-error").textContent = err.message;
        }
      }
    }

    refreshSummary();

    form.addEventListener("submit", async event => {
      event.preventDefault();
      error.textContent = "";

      if (!get("f-auth").checked) {
        error.innerHTML = errorBox(
          "Confirm authorization before starting the assessment."
        );
        return;
      }

      go.disabled = true;
      go.textContent = "Executing security assessment...";

      try {
        const result = await api("/lab-scans", {
          method: "POST",
          body: JSON.stringify({mode})
        });

        if (!result.scan_id || result.status !== "completed") {
          throw new Error("The assessment was not saved.");
        }

        toast("Security assessment completed and saved");

        if (form.isConnected) {
          location.hash = `#results-${numeric(result.scan_id)}`;
        }

      } catch (err) {
        if (form.isConnected) {
          error.innerHTML = errorBox(err.message);
        }
      } finally {
        go.disabled = false;
        go.textContent = "Start scan";
      }
    });
  }

  function viewScanForm() {
    main.innerHTML = `
      <section class="scanner-shell">
        <div class="scanner-hero card">
          <div>
            <span class="section-mark">AUTHORIZED TESTING ONLY</span>
            <h2>Scan and monitor your applications</h2>
          </div>
          <div class="scanner-badges">
            <span class="scanner-badge success">Loopback ready</span>
            <span class="scanner-badge">Signed-in checks</span>
          </div>
        </div>

        <div class="scanner-layout">
          <div class="card scan-form-card">
            <div class="preset-row">
              <button type="button" class="btn ghost sm" data-preset="8001">Vulnerable lab <span>8001</span></button>
              <button type="button" class="btn ghost sm" data-preset="8002">Fixed lab <span>8002</span></button>
        <button type="button" class="btn ghost sm" data-preset="8003">
          JWT lab 8003
        </button>
            </div>

            <form id="scan-form" novalidate>
              <div class="field-block">
                <label for="f-url">Target base URL</label>
                <input id="f-url" type="url" required placeholder="http://127.0.0.1:8001" value="http://127.0.0.1:8001">
              </div>

              <div class="field-block">
                <label for="f-name">Assessment name <span class="optional">(optional)</span></label>
                <input id="f-name" type="text" maxlength="120" placeholder="e.g. Local lab baseline">
              </div>

              <details class="opt">
                <summary>Test accounts <span>Authentication and authorization checks</span></summary>
                <div class="account-grid">
                  <div><label for="f-u1">User 1 name</label><input id="f-u1" type="text" autocomplete="off"></div>
                  <div><label for="f-p1">User 1 password</label><input id="f-p1" type="password" autocomplete="off"></div>
                  <div><label for="f-u2">User 2 name</label><input id="f-u2" type="text" autocomplete="off"></div>
                  <div><label for="f-p2">User 2 password</label><input id="f-p2" type="password" autocomplete="off"></div>
                </div>
                <p class="form-hint">Two accounts are needed to check object-level authorization. Select a matching local lab preset to enable test credentials. Credentials are cleared when the target changes.</p>
              </details>

              <details class="opt">
                <summary>Advanced authorization <span>Optional security controls</span></summary>

                <div class="account-grid">
                  <div>
                    <label for="f-admin-user">Administrator control username</label>
                    <input id="f-admin-user" type="text" maxlength="100" autocomplete="off">
                  </div>

                  <div>
                    <label for="f-admin-pass">Administrator control password</label>
                    <input id="f-admin-pass" type="password" maxlength="200" autocomplete="new-password">
                  </div>

                  <div>
                    <label for="f-identity">Identity endpoint</label>
                    <input id="f-identity" type="text" value="/api/users/me" maxlength="300">
                  </div>

                  <div>
                    <label for="f-admin-path">Administrator endpoint</label>
                    <input id="f-admin-path" type="text" value="/api/admin/users" maxlength="300">
                  </div>

                  <div>
                    <label for="f-properties">Forbidden response properties</label>
                    <input id="f-properties" type="text" placeholder="password_hash, ssn" maxlength="1000">
                  </div>
                </div>

                <label class="check">
                  <input type="checkbox" id="f-ownership">
                  <span>Verify explicit object ownership</span>
                </label>

                <p class="form-hint">
                  Administrator controls are restricted to loopback targets.
                  Enable ownership verification only for compatible API schemas.
                  Use dedicated synthetic test accounts.
                </p>
              </details>

              <label class="check"><input type="checkbox" id="f-zap"><span>Also run OWASP ZAP <small>Requires a configured ZAP daemon on the server</small></span></label>
              <label class="check consent"><input type="checkbox" id="f-auth" required><span>I own this API or have written permission to test it.</span></label>
              <div id="form-err" aria-live="polite"></div>
              <button class="btn scanner-action" type="submit" id="f-go">Start scan</button>
            </form>
          </div>

          <aside class="card scanner-sidebar">
            <div class="sidebar-header">
              <span class="section-mark">scan coverage</span>
              <span class="sidebar-kicker">Fast path</span>
            </div>

            <div class="sidebar-metric">
              <strong id="scanner-budget">${getScannerOptions().max_requests}</strong>
              <span>Configured request budget</span>
            </div>

            <ul class="scan-checklist">
              <li><span class="check-dot ok"></span> Auth & session checks</li>
              <li><span class="check-dot ok"></span> Broken object access</li>
              <li><span class="check-dot ok"></span> Rate limiting</li>
              <li><span class="check-dot ok"></span> CORS / headers</li>
              <li><span class="check-dot ok"></span> Sensitive data exposure</li>
            </ul>

            <div class="scanner-mini-table">
              <div class="mini-row">
                <span>Latest scan</span>
                <strong id="scanner-last-scan">Loading…</strong>
              </div>
              <div class="mini-row">
                <span>Status</span>
                <strong id="scanner-last-status">—</strong>
              </div>
              <div class="mini-row">
                <span>Requests made</span>
                <strong id="scanner-requests-made">—</strong>
              </div>
              <div class="mini-row">
                <span>Risk</span>
                <strong id="scanner-last-risk">Not assessed</strong>
              </div>
            </div>
            <p id="scanner-summary-error" class="form-hint" role="status" aria-live="polite"></p>
          </aside>
        </div>
      </section>`;

    if (INTERACTIVE_MODE) {
      configureInteractiveScanner();
      return;
    }

    const labCredentials = {
      "8003": ["local-test-user", "local-test-password", "", ""],
      "8001": ["labuser1", "labuser1-test123", "labuser2", "labuser2-test123"],
      "8002": ["labuser1", "labuser1-test123", "labuser2", "labuser2-test123"],
    };
    const target = document.getElementById("f-url");
    const accountFields = ["f-u1", "f-p1", "f-u2", "f-p2"].map(id => document.getElementById(id));
    const clearLabCredentials = () => {
      accountFields.forEach(field => { field.value = ""; });
      document.getElementById("f-admin-user").value = "";
      document.getElementById("f-admin-pass").value = "";
      document.getElementById("f-auth").checked = false;
      document.getElementById("f-ownership").checked = false;
      document.getElementById("f-properties").value = "";
      document.getElementById("f-identity").value = "/api/users/me";
      document.getElementById("f-admin-path").value = "/api/admin/users";
    };
    let selectedLabPreset = null;
    target.addEventListener("input", () => {
      selectedLabPreset = null;
      clearLabCredentials();
    });
    target.addEventListener("change", () => {
      selectedLabPreset = null;
      clearLabCredentials();
    });
    main.querySelectorAll("[data-preset]").forEach(button => button.addEventListener("click", () => {
      const credentials = labCredentials[button.dataset.preset];
      if (!credentials) return;
      clearLabCredentials();
      selectedLabPreset = button.dataset.preset;
      target.value = `http://127.0.0.1:${selectedLabPreset}`;
      credentials.forEach((credential, index) => { accountFields[index].value = credential; });

      if (selectedLabPreset === "8001" || selectedLabPreset === "8002") {
        document.getElementById("f-ownership").checked = true;
        document.getElementById("f-properties").value = "password_hash, ssn";
      }
    }));
    const refreshScannerSummary = async () => {
      const options = getScannerOptions();
      document.getElementById("scanner-budget").textContent = String(options.max_requests);
      const error = document.getElementById("scanner-summary-error");
      error.textContent = "";
      try {
        const scans = await api("/scans?limit=1");
        const latest = scans[0];
        if (!latest) {
          document.getElementById("scanner-last-scan").textContent = "No scans yet";
          document.getElementById("scanner-last-status").textContent = "—";
          document.getElementById("scanner-requests-made").textContent = "—";
          document.getElementById("scanner-last-risk").textContent = "Not assessed";
          return;
        }
        document.getElementById("scanner-last-scan").textContent = `#${numeric(latest.id)} ${latest.name}`;
        document.getElementById("scanner-last-status").textContent = cap(latest.status);
        document.getElementById("scanner-requests-made").textContent = String(numeric(latest.requests_made));
        const risk = latest.status !== "completed" ? "Not assessed"
          : latest.risk_level === "none" ? "No findings" : cap(latest.risk_level);
        document.getElementById("scanner-last-risk").textContent = risk;
      } catch (errorValue) {
        document.getElementById("scanner-last-scan").textContent = "Unavailable";
        document.getElementById("scanner-last-status").textContent = "—";
        document.getElementById("scanner-requests-made").textContent = "—";
        document.getElementById("scanner-last-risk").textContent = "Not assessed";
        error.textContent = `Could not load the latest scan: ${errorValue.message}`;
      }
    };
    refreshScannerSummary();
    document.getElementById("scan-form").addEventListener("submit", async event => {
      event.preventDefault();
      const go = document.getElementById("f-go");
      const error = document.getElementById("form-err");
      error.textContent = "";
      if (!document.getElementById("f-auth").checked) {
        error.innerHTML = errorBox("Confirm that you are authorized to test this target.");
        return;
      }
      const selectedUrl = selectedLabPreset
        ? `http://127.0.0.1:${selectedLabPreset}`
        : null;

      const hasCredentials = [
        ...accountFields,
        document.getElementById("f-admin-user"),
        document.getElementById("f-admin-pass")
      ].some(field => field.value !== "");

      if (hasCredentials && selectedUrl !== target.value.trim()) {
        error.innerHTML = errorBox(
          "Select a matching local lab preset before submitting test credentials."
        );
        return;
      }

      go.disabled = true;
      go.textContent = "Starting assessment…";
      const value = id => document.getElementById(id).value.trim() || null;
      const scanOptions = getScannerOptions();
      document.getElementById("scanner-budget").textContent = String(scanOptions.max_requests);
      const selectedLabUrl = selectedLabPreset ? `http://127.0.0.1:${selectedLabPreset}` : null;
      const includeLabCredentials = selectedLabUrl === value("f-url");



      scanOptions.verify_ownership =
        document.getElementById("f-ownership").checked;

      scanOptions.identity_path =
        value("f-identity") || "/api/users/me";

      scanOptions.admin_path =
        value("f-admin-path") || "/api/admin/users";

      scanOptions.forbidden_properties =
        (value("f-properties") || "")
          .split(",")
          .map(item => item.trim())
          .filter(Boolean);

      scanOptions.admin_username =
        includeLabCredentials ? value("f-admin-user") : null;

      scanOptions.admin_password =
        includeLabCredentials
          ? (document.getElementById("f-admin-pass").value || null)
          : null;
      try {
        const scan = await api("/scans", {method: "POST", body: JSON.stringify({
          base_url: value("f-url"), name: value("f-name"),
          username: includeLabCredentials ? value("f-u1") : null,
          password: includeLabCredentials ? value("f-p1") : null,
          username2: includeLabCredentials ? value("f-u2") : null,
          password2: includeLabCredentials ? value("f-p2") : null,
          use_zap: document.getElementById("f-zap").checked,
          options: scanOptions,
          authorized: true,
        })});
        location.hash = `#results-${numeric(scan.id)}`;
      } catch (errorValue) {
        error.innerHTML = errorBox(errorValue.message);
        go.disabled = false;
        go.textContent = "Start scan";
      }
    });
  }

  function findingMarkup(finding) {
    const certainty = finding.confidence === "confirmed" ? "Confirmed" : "Possible";
    const cvss = finding.cvss_score == null ? "Not scored" : `CVSS ${numeric(finding.cvss_score).toFixed(1)}`;
    const owasp = finding.owasp_id && finding.owasp_name ? `${finding.owasp_id} · ${finding.owasp_name}` : "OWASP mapping unavailable";
    const vector = finding.cvss_vector ? `<h3>CVSS 3.1 vector</h3><pre>${esc(finding.cvss_vector)}</pre>` : "";
    return `<details class="finding ${esc(finding.severity)}"><summary><div class="finding-top">${badge(finding.severity)}<strong class="finding-title">${esc(finding.title)}</strong><span class="certainty ${finding.confidence === "confirmed" ? "confirmed" : "possible"}">${certainty}</span><span class="expand-hint">Details <span aria-hidden="true">⌄</span></span></div><p class="finding-description">${esc(finding.description)}</p><div class="finding-chips"><span class="chip">${esc(owasp)}</span><span class="chip">${cvss}</span><span class="chip endpoint-chip">${esc(finding.method)} ${esc(finding.endpoint)}</span></div></summary><div class="finding-body"><h3>Evidence</h3><pre>${esc(finding.evidence)}</pre>${vector}<h3>Recommended remediation</h3><p>${esc(finding.remediation)}</p></div></details>`;
  }

  function wireFindingFilters(scan) {
    const query = document.getElementById("finding-query");
    const severity = document.getElementById("finding-severity");
    const confidence = document.getElementById("finding-confidence");
    const output = document.getElementById("finding-list");
    const allFindings = scan.findings || [];
    function render() {
      const term = query.value.trim().toLowerCase();
      const filtered = allFindings.filter(finding => {
        const matchesText = !term || `${finding.title} ${finding.description} ${finding.endpoint} ${finding.owasp_name} ${finding.evidence}`.toLowerCase().includes(term);
        return matchesText && (!severity.value || finding.severity === severity.value) &&
          (!confidence.value || finding.confidence === confidence.value);
      });
      if (!allFindings.length) {
        output.innerHTML = `<div class="card empty-state compact"><h2>No findings in this scan</h2><p>The checks that ran produced no findings. A clean scan does not prove the API is secure.</p></div>`;
      } else if (!filtered.length) {
        output.innerHTML = `<div class="card empty-state compact"><h2>No matching findings</h2><p>Adjust or clear the filters to see findings from this scan.</p></div>`;
      } else {
        output.innerHTML = `<div class="finding-list">${filtered.map(findingMarkup).join("")}</div>`;
      }
    }
    [query, severity, confidence].forEach(control => control.addEventListener("input", render));
    [severity, confidence].forEach(control => control.addEventListener("change", render));
    render();
  }

  function findingPanel(scan, selector = "") {
    const counts = scan.counts || {};
    return `<section class="findings-view">${selector}<div class="findings-context"><div><span class="section-mark">SCAN #${numeric(scan.id)} · ${esc(fmt(scan.created_at))}</span><h2>${esc(scan.name)}</h2><p class="url-line">${esc(scan.target_url)}</p></div><div class="context-actions"><a class="text-link" href="#results-${numeric(scan.id)}">Scan details <span aria-hidden="true">↗</span></a></div></div>
      <div class="counter-grid">${SEVERITIES.map(severity => `<div class="counter ${severity}${numeric(counts[severity]) ? "" : " zero"}"><span class="counter-label">${cap(severity)}</span><strong>${numeric(counts[severity])}</strong></div>`).join("")}</div>
      <div class="filters finding-filters"><label class="search-control"><span class="sr-only">Search findings</span><input id="finding-query" type="search" placeholder="Search title, endpoint, evidence…" aria-label="Search findings"></label>
        <label><span class="sr-only">Filter by severity</span><select id="finding-severity" aria-label="Filter by severity"><option value="">All severities</option>${SEVERITIES.map(severity => `<option value="${severity}">${cap(severity)}</option>`).join("")}</select></label>
        <label><span class="sr-only">Filter by confidence</span><select id="finding-confidence" aria-label="Filter by confidence"><option value="">All confidence</option><option value="confirmed">Confirmed</option><option value="possible">Possible</option></select></label>
      </div><div id="finding-list"></div></section>`;
  }

  async function viewFindings() {
    main.innerHTML = loading("Loading findings…");
    const scans = await api("/scans?limit=100");
    const completed = scans.filter(scan => scan.status === "completed");
    if (!completed.length) {
      main.innerHTML = `<section class="card empty-state"><span class="section-mark">FINDINGS</span><h2>No completed scans</h2><p>Run an assessment before reviewing findings.</p><a class="btn" href="#scan">Start a scan</a></section>`;
      return;
    }
    const initial = completed.find(scan => countFindings(scan.counts) > 0) || completed[0];
    const options = completed.map(scan => `<option value="${numeric(scan.id)}"${scan.id === initial.id ? " selected" : ""}>#${numeric(scan.id)} · ${esc(scan.name)} · ${esc(scan.target_url)}</option>`).join("");
    main.innerHTML = `<div class="card findings-shell"><label class="scan-select-label" for="findings-scan">Assessment</label><select id="findings-scan" aria-label="Select a scan to review">${options}</select></div><div id="findings-content">${loading("Loading selected scan…")}</div>`;
    const selector = document.getElementById("findings-scan");
    let requestId = 0;
    async function loadSelected() {
      const currentRequest = ++requestId;
      const content = document.getElementById("findings-content");
      content.innerHTML = loading("Loading scan findings…");
      try {
        const scan = await api(`/scans/${numeric(selector.value)}`);
        if (currentRequest !== requestId) return;
        content.innerHTML = findingPanel(scan);
        wireFindingFilters(scan);
      } catch (error) {
        if (currentRequest === requestId) content.innerHTML = errorBox(error.message);
      }
    }
    selector.addEventListener("change", loadSelected);
    await loadSelected();
  }

  function reportActions(scan) {
    if (scan.status !== "completed") return `<span class="quiet">Available when complete</span>`;
    return `<div class="report-actions"><button class="btn ghost sm" type="button" data-download="${numeric(scan.id)}" data-format="pdf">PDF</button><button class="btn ghost sm" type="button" data-download="${numeric(scan.id)}" data-format="json">JSON</button><button class="btn ghost sm" type="button" data-download="${numeric(scan.id)}" data-format="csv">CSV</button></div>`;
  }

  async function viewReports() {
    main.innerHTML = loading("Loading assessments and reports…");
    const scans = await api("/scans?limit=100");
    const ready = scans.filter(scan => scan.status === "completed").length;
    main.innerHTML = `
      <div class="report-summary">
        <article class="card report-stat"><span class="section-mark">ASSESSMENTS</span><strong>${scans.length}</strong><span class="quiet">Total scans</span></article>
        <article class="card report-stat"><span class="section-mark">EXPORTS</span><strong>${ready}</strong><span class="quiet">Reports ready</span></article>
        <article class="card report-cta"><div><span class="section-mark">NEXT STEP</span><h2>Run a new assessment</h2><p>Generate fresh evidence for an authorized target.</p></div><a class="btn" href="#scan">New assessment</a></article>
      </div>
      <section class="card reports-card"><div class="section-heading"><div><span class="section-mark">ASSESSMENT ARCHIVE</span><h2>Reports</h2></div><span class="quiet">${scans.length} scan(s)</span></div>
      ${scans.length ? `<div class="report-list">${scans.map(scan => `<article class="report-row"><div class="report-ident"><a href="#results-${numeric(scan.id)}">${esc(scan.name)}</a><span class="target-url">${esc(scan.target_url)}</span><span class="report-date">${esc(fmt(scan.created_at))}</span></div><div class="report-risk">${scan.status === "completed" ? `${badge(scan.risk_level)}<span>${numeric(scan.risk_score)}/100</span>` : `<span class="status ${esc(scan.status)}">${esc(cap(scan.status))}</span>`}</div><div class="report-downloads">${reportActions(scan)}</div></article>`).join("")}</div>` : `<div class="empty-state compact"><h2>No reports yet</h2><p>Completed assessments and their exports will appear here.</p><a class="btn" href="#scan">Start a scan</a></div>`}</section>`;
    main.querySelectorAll("[data-download]").forEach(button => button.addEventListener("click", () => {
      const id = numeric(button.dataset.download);
      const format = button.dataset.format;
      const path = format === "pdf" ? `/scans/${id}/report.pdf` : `/scans/${id}/export.${format}`;
      download(path, `apishield-scan-${id}.${format}`);
    }));
  }

  function viewSettings() {
    const options = getScannerOptions();
    main.innerHTML = `<section class="card settings-card"><span class="section-mark">PREFERENCES</span><h2>Scanner configuration</h2><p class="intro">Choose the request timeout and maximum request budget for scans started from this browser. Values are sent to the existing scanner configuration; they do not change the server's target allow-list.</p><form id="settings-form" class="settings-form">
      <label for="setting-timeout">Request timeout</label><select id="setting-timeout" aria-label="Request timeout">${SCAN_OPTIONS.timeout.map(value => `<option value="${value}"${options.timeout === value ? " selected" : ""}>${value} seconds</option>`).join("")}</select><p class="settings-hint">Maximum wait for a single target request.</p>
      <label for="setting-budget">Maximum requests per scan</label><select id="setting-budget" aria-label="Maximum requests per scan">${SCAN_OPTIONS.max_requests.map(value => `<option value="${value}"${options.max_requests === value ? " selected" : ""}>${value} requests</option>`).join("")}</select><p class="settings-hint">A lower budget limits scan traffic. The scanner still enforces its request budget.</p>
      <div class="settings-actions"><button class="btn" type="submit">Save settings</button><button class="btn ghost" id="settings-reset" type="button">Reset defaults</button></div><p id="settings-feedback" class="settings-feedback" role="status" aria-live="polite"></p>
      </form><div class="settings-divider"></div><h2>API access</h2><p class="settings-hint">An API key, when required by the server, is kept in this browser session only.</p><button class="btn ghost sm" id="clear-api-key" type="button">Clear saved API key</button></section>`;
    const timeout = document.getElementById("setting-timeout");
    const budget = document.getElementById("setting-budget");
    const feedback = document.getElementById("settings-feedback");
    document.getElementById("settings-form").addEventListener("submit", event => {
      event.preventDefault();
      try {
        localStorage.setItem("apishield_timeout", timeout.value);
        localStorage.setItem("apishield_max_requests", budget.value);
        feedback.textContent = "Settings saved in this browser and will apply to new scans.";
      } catch {
        feedback.textContent = "Could not save settings in this browser. Check storage permissions.";
      }
    });
    document.getElementById("settings-reset").addEventListener("click", () => {
      try {
        localStorage.removeItem("apishield_timeout");
        localStorage.removeItem("apishield_max_requests");
        timeout.value = String(SCAN_DEFAULTS.timeout);
        budget.value = String(SCAN_DEFAULTS.max_requests);
        feedback.textContent = "Default scan settings restored.";
      } catch {
        feedback.textContent = "Could not reset settings in this browser.";
      }
    });
    document.getElementById("clear-api-key").addEventListener("click", () => {
      sessionStorage.removeItem("apishield_key");
      toast("Saved API key cleared for this session.");
    });
  }

  async function viewResult(id) {
    main.innerHTML = loading("Loading scan results…");
    const scan = await api(`/scans/${numeric(id)}`);
    if (scan.status === "queued" || scan.status === "running") {
      main.innerHTML = `<section class="card scan-progress-card"><span class="section-mark">SCAN #${numeric(scan.id)}</span><div class="progress-heading"><h2>Assessment ${esc(scan.status)}…</h2><span class="status ${esc(scan.status)}">${esc(cap(scan.status))}</span></div><p class="url-line">${esc(scan.target_url)}</p><div class="progress-track" role="progressbar" aria-label="Scan progress" aria-valuemin="0" aria-valuemax="100" aria-valuetext="Scan is running; exact progress is not reported"><span></span></div><p class="quiet">The scanner does not report a percentage. This indicator shows that work is in progress; results will appear when the scan completes.</p></section>`;
      pollTimer = setTimeout(() => {
        if (location.hash === `#results-${numeric(id)}`) route();
      }, 1600);
      return;
    }
    if (scan.status === "failed") {
      main.innerHTML = `<section class="card"><div class="section-mark">SCAN #${numeric(scan.id)}</div><h2>${esc(scan.name)}</h2>${errorBox(`Assessment failed: ${scan.error || "unknown error"}`)}<a class="btn ghost" href="#reports">Back to reports</a></section>`;
      return;
    }
    main.innerHTML = `<div class="result-summary card"><div class="section-heading"><div><span class="section-mark">COMPLETED ASSESSMENT · #${numeric(scan.id)}</span><h2>${esc(scan.name)}</h2><span class="target-url">${esc(scan.target_url)}</span></div><div class="result-actions"><button class="btn sm" type="button" data-format="pdf">Download PDF</button><button class="btn ghost sm" type="button" data-format="json">JSON</button><button class="btn ghost sm" type="button" data-format="csv">CSV</button></div></div><div class="result-meta"><span>Risk ${badge(scan.risk_level)}</span><span>Posture <b>${numeric(scan.risk_score)}/100</b></span><span>Requests <b>${numeric(scan.requests_made)}</b></span><span>Finished <b>${esc(fmt(scan.finished_at))}</b></span></div><details class="opt"><summary>Scan activity log</summary><pre>${esc(scan.log)}</pre></details></div><div class="card" id="security-assessment">
    <h2>Security Control Assessment</h2>
    ${(scan.assessment_records || []).length
      ? (scan.assessment_records || []).map(record => `
        <details class="opt">
          <summary>
            ${esc(record.check === "test-account-login" ? "Test account authentication" : record.check)} |
            ${esc(record.check === "test-account-login" && record.status === "NOT_DETECTED" ? "SUCCESSFUL" : record.status)}
          </summary>
          <p>Requests: ${numeric(record.requests)}</p>
          ${Object.entries(record.assessment || {}).map(
            ([key, value]) => `
              <p>${esc(key.replace(/_/g, " "))}:
              <b>${esc(String(value))}</b></p>
            `
          ).join("")}
        </details>
      `).join("")
      : "<p>No structured assessment records available.</p>"
    }
    <p>Results apply only to the checks that were executed.</p>
    </div><div id="result-findings"></div>`;
    main.querySelectorAll("[data-format]").forEach(button => button.addEventListener("click", () => {
      const format = button.dataset.format;
      const path = format === "pdf" ? `/scans/${numeric(scan.id)}/report.pdf` : `/scans/${numeric(scan.id)}/export.${format}`;
      download(path, `apishield-scan-${numeric(scan.id)}.${format}`);
    }));
    document.getElementById("result-findings").innerHTML = findingPanel(scan);
    wireFindingFilters(scan);
  }

  function viewAuth(mode = "login") {
    if (INTERACTIVE_MODE) mode = "login";

    pageTitle.textContent = mode === "register" ? "Create account" : "Sign in";
    main.innerHTML = `
      <section class="card auth-card">
        <div class="section-mark">APISHIELD ACCOUNT</div>
        <h2>${mode === "register" ? "Create account" : "Sign in"}</h2>
        <form id="auth-form" class="auth-form">
          <label>Email<input id="auth-email" type="email" autocomplete="email" maxlength="320" required></label>
          <label>Password<input id="auth-password" type="password" autocomplete="${mode === "register" ? "new-password" : "current-password"}" minlength="${mode === "register" ? "10" : "1"}" maxlength="200" required></label>
          <button class="btn" type="submit">${mode === "register" ? "Register" : "Sign in"}</button>
        </form>
        <button class="btn ghost auth-switch" type="button" id="auth-switch">${mode === "register" ? "Already have an account? Sign in" : "Create an account"}</button>
        <div id="auth-error" class="quiet" role="alert"></div>
      </section>`;
    if (INTERACTIVE_MODE) {
      document.getElementById("auth-switch").hidden = true;
    }
    document.getElementById("auth-switch").addEventListener("click", () => viewAuth(mode === "register" ? "login" : "register"));
    document.getElementById("auth-form").addEventListener("submit", async event => {
      event.preventDefault();
      const email = document.getElementById("auth-email").value.trim();
      const password = document.getElementById("auth-password").value;
      try {
        const response = await fetch(`/api/auth/${mode}`, {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({email, password}),
        });
        const body = await response.json();
        if (!response.ok) throw new Error(body.detail || "Authentication failed.");
        sessionStorage.setItem("apishield_access", body.access_token);
        localStorage.setItem("apishield_refresh", body.refresh_token);
        location.hash = "#dashboard";
        route();
      } catch (error) {
        document.getElementById("auth-error").textContent = error.message;
      }
    });
  }


  function viewInteractiveScan() {
    main.innerHTML = `
      <section class="card">
        <div class="section-mark">APISHIELD INTERACTIVE SECURITY LAB</div>
        <h2>API Vulnerability Assessment</h2>
        <p>Execute real security checks against a controlled laboratory API.</p>

        <form id="lab-scan-form" class="auth-form">
          <label>Target environment
            <select id="lab-mode">
              <option value="vulnerable">Vulnerable API Laboratory</option>
              <option value="fixed">Fixed API Laboratory</option>
            </select>
          </label>

          <p class="quiet">
            Maximum 60 requests per scan.
            Five scans per account every 24 hours.
            External targets are disabled.
          </p>

          <button class="btn" id="lab-start" type="submit">
            Start Security Scan
          </button>
        </form>

        <div id="lab-result" role="status" aria-live="polite"></div>
      </section>`;

    const form = document.getElementById("lab-scan-form");
    const button = document.getElementById("lab-start");
    const output = document.getElementById("lab-result");

    form.addEventListener("submit", async event => {
      event.preventDefault();

      const mode = document.getElementById("lab-mode").value;

      button.disabled = true;
      output.innerHTML = loading("Executing API security checks...");

      try {
        const result = await api("/lab-scans", {
          method: "POST",
          body: JSON.stringify({mode})
        });

        const findings = result.findings || [];
        const assessments = result.assessments || [];

        output.innerHTML = `
          <section class="card">
            <div class="section-mark">REAL LABORATORY RESULTS</div>
            <h2>Scan completed</h2>
            <p>Environment: ${esc(result.mode)}</p>
            <p>HTTP requests: ${numeric(result.requests_made)}</p>
            <h3>${findings.length} findings</h3>

            ${findings.length ? findings.map(finding => `
              <section class="card">
                ${badge(finding.severity)}
                <h3>${esc(finding.title)}</h3>
                <p>${esc(finding.check_id)}</p>
              </section>
            `).join("") : `
              <p>No findings from the executed checks.
              This does not prove complete security.</p>
            `}

            <h3>Assessment records</h3>

            ${assessments.map(record => `
              <p>${esc(record.check)}:
                <strong>${esc(record.status)}</strong>
                (${numeric(record.requests)} requests)
              </p>
            `).join("")}
          </section>`;


        const actions = document.createElement("div");

        actions.innerHTML = `
          <a class="btn" href="#results-${numeric(result.scan_id)}">
            View Full Security Report
          </a>
          <a class="btn ghost" href="#dashboard">
            View Updated Dashboard
          </a>
        `;

        output.appendChild(actions);

        toast("Security scan saved successfully");


      } catch (error) {
        output.innerHTML = errorBox(error.message);
      } finally {
        button.disabled = false;
      }
    });
  }

  async function route() {
    if ((!CLOUD_DEMO || INTERACTIVE_MODE) && !sessionStorage.getItem("apishield_access") && !sessionStorage.getItem("apishield_key") && !localStorage.getItem("apishield_refresh")) {
      viewAuth(location.hash === "#register" ? "register" : "login");
      return;
    }
    clearTimeout(pollTimer);
    clearInterval(activityTimer);
    activityTimer = null;
    dashboardRequestId += 1;
    const hash = location.hash.slice(1) || "dashboard";
    const parts = hash.split("-");
    const routeName = parts[0];
    document.querySelectorAll("[data-nav]").forEach(link => {
      const active = routeName === "results" ? "findings" : routeName === "history" ? "reports" : routeName;
      link.classList.toggle("active", link.dataset.nav === active);
    });
    pageTitle.textContent = ({
      dashboard: "Security Dashboard", findings: "Vulnerability Findings", reports: "Security Reports",
      history: "Security Reports", scan: "API Scanner", settings: "Settings", results: "Scan Results",
    })[routeName] || "Dashboard";
    try {
      if (routeName === "scan") {
        viewScanForm();
      }
      else if (routeName === "findings") await viewFindings();
      else if (routeName === "reports" || routeName === "history") await viewReports();
      else if (routeName === "settings") viewSettings();
      else if (routeName === "results" && /^\d+$/.test(parts[1] || "")) await viewResult(parts[1]);
      else await renderNetFortressDashboard();
    } catch (error) {
      main.innerHTML = `${errorBox(error.message)}<button class="btn ghost" id="retry" type="button">Retry</button>`;
      document.getElementById("retry").addEventListener("click", route);
    }
  }

  document.getElementById("key-btn").addEventListener("click", () => {
    const entered = prompt("Enter the API key for this server. It is stored for this browser session only:");
    if (entered !== null) {
      if (entered.trim()) sessionStorage.setItem("apishield_key", entered.trim());
      else sessionStorage.removeItem("apishield_key");
      toast(entered.trim() ? "API key saved for this session." : "API key cleared.");
    }
  });
  document.getElementById("account-btn").addEventListener("click", async () => {
    const refresh = localStorage.getItem("apishield_refresh");
    if (refresh) {
      try {
        await fetch("/api/auth/logout", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${sessionStorage.getItem("apishield_access") || ""}`,
          },
          body: JSON.stringify({refresh_token: refresh}),
        });
      } catch {}
    }
    sessionStorage.removeItem("apishield_access");
    sessionStorage.removeItem("apishield_key");
    localStorage.removeItem("apishield_refresh");
    viewAuth("login");
  });
  document.getElementById("notifications-btn").addEventListener("click", () => {
    if (location.hash !== "#dashboard") location.hash = "#dashboard";
    else {
      const stream = document.getElementById("live-stream-card");
      if (stream) stream.scrollIntoView({behavior: "smooth", block: "start"});
    }
  });
  window.addEventListener("hashchange", route);
  route();
})();

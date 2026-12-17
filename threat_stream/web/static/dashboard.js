"use strict";

const element = id => document.getElementById(id);
const filters = element("filters");
const safeTestButton = element("safe-test");
let activeFilters = new URLSearchParams(new FormData(filters));
let liveStream = false;
let safeTestRunning = false;
const number = new Intl.NumberFormat("en", {maximumFractionDigits: 1});
const date = new Intl.DateTimeFormat("en-GB", {month: "short", day: "numeric", timeZone: "UTC"});
const clock = new Intl.DateTimeFormat("en-GB", {hour: "2-digit", minute: "2-digit", timeZone: "UTC"});
const scores = [
  ["rules", "Rules and IOC", "#ff9a80"],
  ["anomaly", "Anomaly", "#8eaaff"],
  ["correlation", "Correlation", "#c49bfe"],
  ["honeypot", "Honeypot", "#f3c471"],
  ["threat", "Threat score", "#66e3ce"],
];
const activity = [
  ["network", "Network events", "#66e3ce"],
  ["endpoint", "Process starts", "#c49bfe"],
];
let currentRequest;

function node(tag, contents, className) {
  const output = document.createElement(tag);
  if (contents !== undefined) output.textContent = contents;
  if (className) output.className = className;
  return output;
}

function renderLegend(id, lines) {
  element(id).replaceChildren(...lines.map(([key, label]) => {
    const entry = node("li");
    entry.append(node("span", undefined, "key " + key), node("span", label));
    return entry;
  }));
}

function chart(id, lines, fixedMax = null) {
  const canvas = element(id);
  const reading = element(id + "-reading");
  const context = canvas.getContext("2d");
  let data = [];
  let selected = -1;
  let bounds = {};

  function draw() {
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width || !height) return;
    const pixelRatio = window.devicePixelRatio || 1;
    canvas.width = width * pixelRatio;
    canvas.height = height * pixelRatio;
    context.scale(pixelRatio, pixelRatio);
    context.font = "11px system-ui, sans-serif";
    context.fillStyle = "#9eafc4";
    if (!data.length) {
      context.fillText("No windows match the filters", 12, height / 2);
      return;
    }
    const padding = {left: 38, right: 12, top: 12, bottom: 25};
    const plotWidth = width - padding.left - padding.right;
    const plotHeight = height - padding.top - padding.bottom;
    const last = data.length - 1;
    const start = data[0].bucket;
    const span = Math.max(1, data[last].bucket - start);
    const maximum = fixedMax ?? Math.max(4, ...data.flatMap(row => lines.map(([key]) => row[key])));
    const y = value => padding.top + (1 - value / maximum) * plotHeight;
    const x = timestamp => padding.left + (last ? (timestamp - start) / span : 0.5) * plotWidth;
    bounds = {left: padding.left, plotWidth, start, span};
    context.textAlign = "right";
    context.textBaseline = "middle";
    for (let tick = 0; tick <= 4; tick++) {
      const value = (maximum / 4) * tick;
      const at = y(value);
      context.beginPath();
      context.strokeStyle = "#27374d";
      context.lineWidth = 1;
      context.moveTo(padding.left, at);
      context.lineTo(width - padding.right, at);
      context.stroke();
      context.fillText(number.format(value), padding.left - 6, at);
    }
    const ticks = last ? (width < 480 ? 3 : 5) : 1;
    for (let tick = 0; tick < ticks; tick++) {
      const timestamp = last ? start + span * tick / (ticks - 1) : start;
      const instant = new Date(timestamp * 1000);
      const label = span >= 86400 ? date.format(instant) : clock.format(instant);
      context.textAlign = tick === 0 ? "left" : tick === ticks - 1 ? "right" : "center";
      context.fillText(label, x(timestamp), height - 8);
    }
    for (const [key, , color] of lines) {
      context.strokeStyle = color;
      context.fillStyle = color;
      context.lineWidth = key === "threat" ? 2.4 : 1.45;
      context.beginPath();
      data.forEach((row, index) => {
        const pointX = x(row.bucket);
        const pointY = y(row[key]);
        if (index === 0) context.moveTo(pointX, pointY);
        else context.lineTo(pointX, pointY);
      });
      context.stroke();
      if (!last || selected >= 0) {
        const record = data[Math.max(0, selected)];
        context.beginPath();
        context.arc(x(record.bucket), y(record[key]), 3, 0, Math.PI * 2);
        context.fill();
      }
    }
  }

  canvas.addEventListener("pointermove", event => {
    if (!data.length || !bounds.plotWidth) return;
    const offset = event.clientX - canvas.getBoundingClientRect().left;
    const point = bounds.start + (offset - bounds.left) / bounds.plotWidth * bounds.span;
    selected = data.reduce((best, entry, index) =>
      Math.abs(entry.bucket - point) < Math.abs(data[best].bucket - point) ? index : best, 0);
    const record = data[selected];
    const instant = new Date(record.bucket * 1000);
    reading.textContent = [
      date.format(instant) + " " + clock.format(instant) + " UTC",
      ...lines.map(([key, label]) => label + " " + number.format(record[key])),
    ].join(" · ");
    reading.hidden = false;
    draw();
  });
  canvas.addEventListener("pointerleave", () => {
    selected = -1;
    reading.hidden = true;
    draw();
  });
  new ResizeObserver(draw).observe(canvas);
  return series => {
    data = series;
    selected = -1;
    reading.hidden = true;
    draw();
  };
}

renderLegend("score-legend", scores);
renderLegend("activity-legend", activity);
const drawScores = chart("scores", scores, 100);
const drawActivity = chart("activity", activity);

function renderOverview(overview) {
  const connections = overview.recent_connections || [];
  element("connection-panel").hidden = connections.length === 0;
  element("connection-rows").replaceChildren(...connections.map(entry => {
    const row = node("tr");
    const remote = entry.remote_ip.includes(":") ? "[" + entry.remote_ip + "]" : entry.remote_ip;
    row.append(
      node("td", entry.event_time.slice(11, 19)), node("td", entry.host),
      node("td", entry.app || "—"), node("td", remote + ":" + entry.remote_port),
      node("td", entry.protocol.toUpperCase()), node("td", entry.bytes_in == null ? "—" : number.format(entry.bytes_in)),
      node("td", entry.bytes_out == null ? "—" : number.format(entry.bytes_out)),
    );
    return row;
  }));
  const totals = overview.totals;
  liveStream = overview.mode === "stream";
  if (safeTestButton) safeTestButton.disabled = !liveStream || safeTestRunning;
  const computer = filters.elements.host;
  const selected = computer.value;
  const hosts = overview.hosts || [];
  if (hosts.join("\n") !== Array.from(computer.options).slice(1).map(option => option.value).join("\n")) {
    computer.replaceChildren(new Option("All computers", ""), ...hosts.map(host => new Option(host, host)));
    computer.value = hosts.includes(selected) ? selected : "";
  }
  const mode = element("mode");
  mode.textContent = {demo: "Synthetic demo", replay: "Replay results", stream: "Live stream"}[overview.mode];
  mode.hidden = false;
  const {first, last} = overview.available;
  element("coverage").textContent = first
    ? date.format(new Date(first)) + " – " + date.format(new Date(last)) + " " + last.slice(0, 4) + " (UTC)"
    : "Waiting for scored telemetry";
  element("window-count").textContent = number.format(totals.windows);
  element("alert-count").textContent = number.format(totals.alerts);
  element("peak-score").textContent = totals.peak === null ? "—" : number.format(totals.peak);
  element("entity-count").textContent = number.format(totals.entities);
  element("interval").textContent = number.format(overview.bucket_seconds / 60) + "-min buckets";

  const levels = ["Critical", "High", "Medium", "Low", "Normal"].map(level => {
    const count = overview.levels[level];
    const classification = level.toLowerCase();
    const row = node("li");
    const bar = node("progress", undefined, classification);
    bar.max = totals.windows || 1;
    bar.value = count;
    bar.setAttribute("aria-label", level + " windows");
    row.append(node("span", level, "badge " + classification), bar, node("span", number.format(count), "count"));
    return row;
  });
  element("levels").replaceChildren(...levels);

  const entities = overview.entities.map(entry => {
    const row = node("li");
    const button = node("button");
    button.type = "button";
    button.title = entry.entity;
    button.append(node("span", entry.entity), node("strong", number.format(entry.peak)));
    button.addEventListener("click", () => {
      filters.elements.host.value = "";
      filters.elements.entity.value = entry.entity;
      applyFilters();
    });
    row.append(button);
    return row;
  });
  element("entities").replaceChildren(...entities);

  const windows = overview.windows.map(entry => {
    const row = node("tr");
    const badge = node("td");
    badge.append(node("span", entry.alert_level, "badge " + entry.alert_level.toLowerCase()));
    const evidence = node("td");
    const details = node("details");
    details.append(node("summary", entry.driver ? entry.driver.replaceAll("_", " ") : "Signal scores"));
    const signals = [
      ["Rules and IOC", entry.rule_100], ["Anomaly", entry.anomaly_100],
      ["Correlation", entry.corr_100], ["Honeypot", entry.honeypot_100],
    ];
    for (const [label, value] of signals) details.append(node("p", label + " " + number.format(value)));
    evidence.append(details);
    row.append(node("td", entry.window_start.replace("T", " ").replace("Z", "")),
      node("td", entry.entity), badge, node("td", number.format(entry.threat_score)), evidence);
    return row;
  });
  if (!windows.length) {
    const row = node("tr");
    const cell = node("td", "No scored windows match the filters.");
    cell.colSpan = 5;
    row.append(cell);
    windows.push(row);
  }
  element("windows").replaceChildren(...windows);
  element("data").hidden = false;
  drawScores(overview.series);
  drawActivity(overview.series);
}

async function getOverview(query, signal) {
  if (document.body.dataset.source === "snapshot") {
    const {loadDemoOverview} = await import("./demo-overview.mjs");
    return loadDemoOverview(query, signal);
  }

  const response = await fetch("/api/overview?" + query, {signal});
  const overview = await response.json();
  if (!response.ok) throw new Error(overview.error);
  return overview;
}

async function load() {
  currentRequest?.abort();
  currentRequest = new AbortController();
  try {
    const overview = await getOverview(activeFilters, currentRequest.signal);
    renderOverview(overview);
    element("status").textContent = "";
  } catch (error) {
    if (error.name !== "AbortError") {
      element("status").textContent = error.message || "Could not load scored windows.";
      element("data").hidden = true;
    }
  }
}

function applyFilters() {
  activeFilters = new URLSearchParams(new FormData(filters));
  return load();
}

async function runSafeTest() {
  const status = element("safe-test-status");
  safeTestRunning = true;
  safeTestButton.disabled = true;
  status.textContent = "Sending a synthetic test event…";
  try {
    const response = await fetch("/api/safe-test", {
      method: "POST", headers: {"X-Threat-Stream-Test": "1"},
    });
    const test = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(test.error || "Could not start the safe test.");
    status.textContent = "Test queued. Waiting for Spark to score it. This can take a few minutes.";

    const day = test.window_start.slice(0, 10);
    const query = new URLSearchParams({host: test.host, from: day, to: day});
    const deadline = Date.now() + 200000;
    do {
      const overview = await getOverview(query);
      const alert = overview.windows.find(window =>
        window.window_start === test.window_start && window.alert_level === "Critical");
      if (alert) {
        const computer = filters.elements.host;
        if (!Array.from(computer.options).some(option => option.value === test.host)) {
          computer.add(new Option(test.host, test.host));
        }
        for (const field of ["from", "to", "level", "entity"]) filters.elements[field].value = "";
        computer.value = test.host;
        await applyFilters();
        status.textContent = `Synthetic alert confirmed · ${alert.alert_level} · ${number.format(alert.threat_score)}/100`;
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 5000));
    } while (Date.now() < deadline);
    status.textContent = "The test was queued, but no alert has appeared yet. Check the Spark service logs.";
  } catch (error) {
    status.textContent = error.message || "Could not verify the safe test.";
  } finally {
    safeTestRunning = false;
    safeTestButton.disabled = !liveStream;
  }
}

safeTestButton?.addEventListener("click", runSafeTest);
filters.addEventListener("submit", event => {
  event.preventDefault();
  applyFilters();
});
filters.elements.host.addEventListener("change", () => {
  filters.elements.entity.value = "";
  applyFilters();
});
filters.addEventListener("reset", () => setTimeout(applyFilters, 0));
element("refresh")?.addEventListener("click", applyFilters);
setInterval(() => {
  if (liveStream && !document.hidden) load();
}, 10000);
load();

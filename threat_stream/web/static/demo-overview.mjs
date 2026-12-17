const LEVELS = ["Normal", "Low", "Medium", "High", "Critical"];
const BUCKET_MINUTES = [1, 5, 15, 30, 60, 180, 360, 720, 1440];
const SCORE_FIELDS = {
  threat: "threat_score",
  rules: "rule_100",
  anomaly: "anomaly_100",
  correlation: "corr_100",
  honeypot: "honeypot_100",
};

function readDate(value, field) {
  if (!value) return "";
  const date = new Date(value + "T00:00:00Z");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || Number.isNaN(date.getTime())
      || date.toISOString().slice(0, 10) !== value) {
    throw new Error(field + " must be a YYYY-MM-DD date");
  }
  return value;
}

function alerting(row) {
  return row.alert_level !== "Normal" && row.alert_level !== "Low";
}

export function overviewFromRows(rows, params) {
  const from = readDate(params.get("from"), "from");
  const to = readDate(params.get("to"), "to");
  const level = params.get("level");
  const host = params.get("host");
  const entity = (params.get("entity") ?? "").trim().toLowerCase();
  if (level && !LEVELS.includes(level)) throw new Error("Unknown alert level");
  if (entity.length > 120) throw new Error("Entity filter is limited to 120 characters");

  // Rows are exported in window order, so filtering preserves the date bounds.
  const matching = rows.filter(row => {
    const day = row.window_start.slice(0, 10);
    return (!from || day >= from) && (!to || day <= to)
      && (!level || row.alert_level === level)
      && (!host || (row.entity_type === "host" && row.entity === host))
      && (!entity || row.entity.toLowerCase().includes(entity));
  });
  const available = {
    first: rows[0]?.window_start ?? null,
    last: rows.at(-1)?.window_start ?? null,
  };
  const totals = {
    windows: matching.length, entities: 0, peak: null, alerts: 0,
    first: matching[0]?.window_start ?? null, last: matching.at(-1)?.window_start ?? null,
  };
  const elapsed = totals.first ? Date.parse(totals.last) - Date.parse(totals.first) : 0;
  const requiredMinutes = elapsed / (96 * 60_000);
  const bucketSeconds = (BUCKET_MINUTES.find(minutes => minutes >= requiredMinutes)
    ?? (Math.floor(requiredMinutes / 1440) + 1) * 1440) * 60;
  const levels = Object.fromEntries(LEVELS.map(key => [key, 0]));
  const entities = new Map();
  const buckets = new Map();

  for (const row of matching) {
    const alert = Number(alerting(row));
    totals.alerts += alert;
    totals.peak = Math.max(totals.peak ?? 0, row.threat_score);
    levels[row.alert_level] += 1;

    if (!entities.has(row.entity)) entities.set(row.entity, {entity: row.entity, peak: 0, alerts: 0});
    const entitySummary = entities.get(row.entity);
    entitySummary.alerts += alert;
    entitySummary.peak = Math.max(entitySummary.peak, row.threat_score);

    const bucket = Math.floor(Date.parse(row.window_start) / (bucketSeconds * 1000)) * bucketSeconds;
    if (!buckets.has(bucket)) {
      buckets.set(bucket, {bucket, threat: 0, rules: 0, anomaly: 0, correlation: 0, honeypot: 0, network: 0, endpoint: 0});
    }
    const seriesPoint = buckets.get(bucket);
    for (const [key, field] of Object.entries(SCORE_FIELDS)) {
      seriesPoint[key] = Math.max(seriesPoint[key], row[field]);
    }
    seriesPoint.network += row.n_events ?? 0;
    seriesPoint.endpoint += row.n_start ?? 0;
  }

  totals.entities = entities.size;
  const compare = (left, right) => left < right ? -1 : left > right ? 1 : 0;
  return {
    mode: "demo", available, totals, levels, bucket_seconds: bucketSeconds,
    hosts: [...new Set(rows.filter(row => row.entity_type === "host").map(row => row.entity))].sort(),
    series: [...buckets.values()],
    entities: [...entities.values()].sort((left, right) => right.peak - left.peak
      || compare(left.entity, right.entity)).slice(0, 6),
    windows: matching.sort((left, right) => right.threat_score - left.threat_score
      || compare(right.window_start, left.window_start) || compare(left.entity, right.entity)).slice(0, 30),
  };
}

let cachedRows;

export async function loadDemoOverview(params, signal) {
  if (!cachedRows) {
    const url = new URL("./scored-windows.json", import.meta.url);
    const response = await fetch(url, {signal});
    if (!response.ok) throw new Error("Could not load the synthetic demo results.");
    cachedRows = await response.json();
  }
  if (signal.aborted) throw new DOMException("Aborted", "AbortError");
  return overviewFromRows(cachedRows, params);
}

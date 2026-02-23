const statusLine = document.getElementById("statusLine");
const collectorModeNode = document.getElementById("collectorMode");
const modelBackendNode = document.getElementById("modelBackend");
const totalSamplesNode = document.getElementById("totalSamples");
const driftStateNode = document.getElementById("driftState");
const alertsTotalNode = document.getElementById("alertsTotal");
const lowSlowEntitiesNode = document.getElementById("lowSlowEntities");
const driftEventsTotalNode = document.getElementById("driftEventsTotal");
const topEntitiesNode = document.getElementById("topEntities");
const alertsBody = document.getElementById("alertsBody");
const driftBody = document.getElementById("driftBody");
const trendChart = document.getElementById("trendChart");
const injectInput = document.getElementById("injectInput");

const refreshBtn = document.getElementById("refreshBtn");
const resetBtn = document.getElementById("resetBtn");
const injectBtn = document.getElementById("injectBtn");

const anomalyHistory = [];
const maxTrendPoints = 80;
let eventSource;

injectInput.value = JSON.stringify(
  {
    samples: [
      {
        destination: "198.51.100.91:443",
        process_name: "python",
        protocol: "tcp",
        bytes_out: 1200000,
        bytes_in: 35000,
        connections: 1,
      },
    ],
  },
  null,
  2
);

async function requestJson(path, options = {}) {
  const response = await fetch(path, {
    headers: {
      "Content-Type": "application/json",
    },
    ...options,
  });

  if (!response.ok) {
    const message = await response.text();
    throw new Error(message || `Request failed with ${response.status}`);
  }

  return response.json();
}

function updateStatus(message) {
  statusLine.textContent = message;
}

function severityClass(value) {
  if (value === "high") {
    return "severity-high";
  }
  if (value === "medium") {
    return "severity-medium";
  }
  return "severity-low";
}

function driftClass(value) {
  if (value === "malicious_intrusion") {
    return "class-malicious_intrusion";
  }
  return "class-benign_shift";
}

function toLocal(isoString) {
  if (!isoString) {
    return "-";
  }

  return new Date(isoString).toLocaleString();
}

function formatNumber(value) {
  return new Intl.NumberFormat().format(Number(value || 0));
}

function renderTopEntities(summary) {
  const entities = summary.top_risky_entities || [];
  topEntitiesNode.innerHTML = "";

  if (!entities.length) {
    topEntitiesNode.innerHTML = `<p class="status-line">No entities have enough history yet.</p>`;
    return;
  }

  for (const entity of entities) {
    const item = document.createElement("article");
    item.className = "entity-item";
    item.innerHTML = `
      <strong>${entity.destination}</strong>
      <span>${entity.process_name} | total out ${entity.total_out_mb} MB | low-slow hits ${entity.low_slow_hits}</span>
      <span class="entity-risk">risk ${Number(entity.risk_score).toFixed(2)}</span>
    `;
    topEntitiesNode.appendChild(item);
  }
}

function renderAlerts(alerts) {
  alertsBody.innerHTML = "";

  if (!alerts.length) {
    const row = document.createElement("tr");
    row.innerHTML = '<td colspan="6">No alerts yet.</td>';
    alertsBody.appendChild(row);
    return;
  }

  for (const alert of alerts) {
    const row = document.createElement("tr");
    row.innerHTML = `
      <td>${toLocal(alert.timestamp)}</td>
      <td class="${severityClass(alert.severity)}">${alert.severity}</td>
      <td>${alert.type}</td>
      <td title="${alert.entity_key}">${alert.entity_key.slice(0, 34)}${alert.entity_key.length > 34 ? "..." : ""}</td>
      <td>${Number(alert.anomaly_score || 0).toFixed(2)}</td>
      <td>${alert.title}</td>
    `;
    alertsBody.appendChild(row);
  }
}

function renderDrift(events) {
  driftBody.innerHTML = "";

  if (!events.length) {
    const row = document.createElement("tr");
    row.innerHTML = '<td colspan="5">No drift events yet.</td>';
    driftBody.appendChild(row);
    return;
  }

  for (const event of events) {
    const row = document.createElement("tr");
    row.innerHTML = `
      <td>${toLocal(event.timestamp)}</td>
      <td class="${driftClass(event.classification)}">${event.classification}</td>
      <td>${event.impacted_entities}</td>
      <td>${Number(event.impacted_ratio).toFixed(2)}</td>
      <td>${Number(event.average_score).toFixed(2)}</td>
    `;
    driftBody.appendChild(row);
  }
}

function drawTrend() {
  const width = 500;
  const height = 180;
  trendChart.innerHTML = "";

  if (anomalyHistory.length < 2) {
    const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
    text.setAttribute("x", "18");
    text.setAttribute("y", "90");
    text.setAttribute("fill", "#9ebcd1");
    text.setAttribute("font-size", "14");
    text.textContent = "Waiting for anomaly history...";
    trendChart.appendChild(text);
    return;
  }

  const values = anomalyHistory.map((point) => point.score);
  const minValue = Math.min(...values);
  const maxValue = Math.max(...values);
  const range = Math.max(0.1, maxValue - minValue);

  const pathData = anomalyHistory
    .map((point, index) => {
      const x = (index / (anomalyHistory.length - 1)) * (width - 24) + 12;
      const normalized = (point.score - minValue) / range;
      const y = height - normalized * (height - 24) - 12;
      return `${index === 0 ? "M" : "L"}${x.toFixed(2)},${y.toFixed(2)}`;
    })
    .join(" ");

  const baseline = document.createElementNS("http://www.w3.org/2000/svg", "line");
  baseline.setAttribute("x1", "12");
  baseline.setAttribute("x2", String(width - 12));
  baseline.setAttribute("y1", String(height - 12));
  baseline.setAttribute("y2", String(height - 12));
  baseline.setAttribute("stroke", "rgba(169, 196, 214, 0.22)");
  baseline.setAttribute("stroke-width", "1");

  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", pathData);
  path.setAttribute("fill", "none");
  path.setAttribute("stroke", "#4ec4d3");
  path.setAttribute("stroke-width", "2.8");
  path.setAttribute("stroke-linecap", "round");

  trendChart.appendChild(baseline);
  trendChart.appendChild(path);
}

function renderSnapshot(snapshot) {
  const summary = snapshot.summary || {};
  const collector = snapshot.collector || {};
  const alerts = snapshot.alerts || [];
  const drift = snapshot.drift_events || [];

  collectorModeNode.textContent = collector.mode || "-";
  modelBackendNode.textContent = summary.model_backend || "-";
  totalSamplesNode.textContent = formatNumber(summary.total_samples);
  driftStateNode.textContent = summary.learning_frozen_until ? "frozen" : "active";

  alertsTotalNode.textContent = formatNumber(summary.alerts_total);
  lowSlowEntitiesNode.textContent = formatNumber(summary.low_slow_entities);
  driftEventsTotalNode.textContent = formatNumber(summary.drift_events_total);

  if (typeof summary.average_recent_anomaly_score === "number") {
    anomalyHistory.push({
      time: Date.now(),
      score: summary.average_recent_anomaly_score,
    });

    if (anomalyHistory.length > maxTrendPoints) {
      anomalyHistory.shift();
    }
  }

  renderTopEntities(summary);
  renderAlerts(alerts);
  renderDrift(drift);
  drawTrend();

  const reasonText = snapshot.reason ? ` | source: ${snapshot.reason}` : "";
  updateStatus(
    `Live ${new Date(snapshot.time).toLocaleTimeString()} | collector ${collector.active ? "active" : "ingest_only"}${reasonText}`
  );
}

async function refreshSnapshot() {
  const snapshot = await requestJson("/api/snapshot");
  renderSnapshot(snapshot);
}

async function runScenario(scenario) {
  updateStatus(`Running scenario ${scenario}...`);
  await requestJson("/api/simulate", {
    method: "POST",
    body: JSON.stringify({ scenario }),
  });
  await refreshSnapshot();
}

async function resetEngine() {
  updateStatus("Resetting memory...");
  await requestJson("/api/reset", { method: "POST" });
  anomalyHistory.length = 0;
  await refreshSnapshot();
}

async function injectSamples() {
  let parsed;
  try {
    parsed = JSON.parse(injectInput.value);
  } catch (error) {
    updateStatus(`Invalid JSON: ${error.message}`);
    return;
  }

  if (!parsed || !Array.isArray(parsed.samples)) {
    updateStatus('Payload must be shaped as {"samples": [...]}');
    return;
  }

  updateStatus(`Injecting ${parsed.samples.length} sample(s)...`);
  await requestJson("/api/inject", {
    method: "POST",
    body: JSON.stringify(parsed),
  });
  await refreshSnapshot();
}

function connectStream() {
  if (eventSource) {
    eventSource.close();
  }

  eventSource = new EventSource("/api/stream");

  eventSource.onmessage = (event) => {
    try {
      const snapshot = JSON.parse(event.data);
      renderSnapshot(snapshot);
    } catch {
      // Ignore malformed payloads and keep stream alive.
    }
  };

  eventSource.onerror = () => {
    updateStatus("Live stream disconnected, retrying...");
  };
}

for (const button of document.querySelectorAll("button[data-scenario]")) {
  button.addEventListener("click", async () => {
    try {
      await runScenario(button.dataset.scenario);
    } catch (error) {
      updateStatus(`Scenario failed: ${error.message}`);
    }
  });
}

refreshBtn.addEventListener("click", async () => {
  try {
    await refreshSnapshot();
  } catch (error) {
    updateStatus(`Refresh failed: ${error.message}`);
  }
});

resetBtn.addEventListener("click", async () => {
  try {
    await resetEngine();
  } catch (error) {
    updateStatus(`Reset failed: ${error.message}`);
  }
});

injectBtn.addEventListener("click", async () => {
  try {
    await injectSamples();
  } catch (error) {
    updateStatus(`Inject failed: ${error.message}`);
  }
});

refreshSnapshot()
  .then(connectStream)
  .catch((error) => {
    updateStatus(`Initial load failed: ${error.message}`);
    connectStream();
  });

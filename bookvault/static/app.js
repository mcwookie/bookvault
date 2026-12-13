// Small helpers shared by all pages.
async function api(path, opts = {}) {
  const init = { method: opts.method || (opts.body ? "POST" : "GET"), headers: {} };
  if (opts.body instanceof FormData) init.body = opts.body;
  else if (opts.body !== undefined) { init.body = JSON.stringify(opts.body); init.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, init);
  let data = null;
  try { data = await r.json(); } catch (e) { /* empty */ }
  if (!r.ok) throw new Error((data && data.detail) || r.statusText);
  return data;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function ago(ts) {
  if (!ts) return "";
  const s = Date.now() / 1000 - ts;
  if (s < 60) return Math.round(s) + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
}

function dur(a, b) {
  if (!a) return "";
  const s = Math.max(0, (b || Date.now() / 1000) - a);
  return s < 60 ? Math.round(s) + "s" : s < 3600 ? Math.round(s / 60) + "m" : (s / 3600).toFixed(1) + "h";
}

function poll(fn, ms) {
  let stopped = false;
  const tick = async () => {
    if (stopped) return;
    if (!document.hidden) { try { await fn(); } catch (e) { console.warn(e); } }
    setTimeout(tick, ms);
  };
  tick();
  return () => { stopped = true; };
}

function jobRow(j) {
  const pct = Math.round((j.progress || 0) * 100);
  const progress = j.status === "running"
    ? `<div class="bar" title="${pct}%"><i style="width:${pct}%"></i></div><div class="small muted">${esc(j.message || "")}</div>`
    : `<span class="small muted">${esc(j.status === "done" ? (j.outputs[0] || "") : (j.message || ""))}</span>`;
  const actions = [];
  if (j.status === "queued" || j.status === "running") actions.push(`<button class="link" onclick="jobAction(${j.id},'cancel')">cancel</button>`);
  if (["failed", "canceled", "done"].includes(j.status)) actions.push(`<button class="link" onclick="jobAction(${j.id},'retry')">${j.status === "done" ? "redo" : "retry"}</button>`);
  return `<tr>
    <td><a href="/jobs/${j.id}">#${j.id}</a></td>
    <td><a href="/jobs/${j.id}">${esc(j.title || j.kind)}</a><div class="small muted">${esc(j.kind)} · prefers ${esc(j.prefer)}${j.worker ? " · " + esc(j.worker) : ""}</div></td>
    <td><span class="badge ${j.status}">${j.status}</span></td>
    <td style="width:35%">${progress}</td>
    <td class="small muted">${j.status === "queued" ? ago(j.created) : dur(j.started, j.finished)}</td>
    <td>${actions.join(" · ")}</td></tr>`;
}

async function jobAction(id, action) {
  await api(`/api/jobs/${id}/${action}`, { method: "POST", body: {} });
  if (window.refreshJobs) window.refreshJobs();
}

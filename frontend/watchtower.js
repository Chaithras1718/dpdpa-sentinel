/* DPDPA Sentinel: the "watchtower" tabs (live pipeline, scanner, data stores & detection, ledger & audit, access control).
   Everything here is driven by the real API; nothing is simulated in the browser.
   Uses helpers from the main script: api, h, clear, $, me, can, state, describe, fmtTime, renderFeed, scheduleRefresh. */
"use strict";
window.WT = (() => {
  const PANES = ["overview", "pipeline", "scanner", "stores", "ledger", "access"];
  let current = "overview";
  const pct = (v) => Math.round(v);
  const scoreColor = (s) => (s >= 80 ? "var(--ok)" : s >= 50 ? "var(--med)" : "var(--crit)");
  const SEV = { critical: "critical", high: "high", medium: "medium", low: "low" };
  const when = (t) => (t ? new Date(t * 1000).toLocaleString([], { hour12: false }) : "");
  const th = (cols) => h("thead", {}, h("tr", {}, cols.map((c) => h("th", {}, c))));
  const table = (cols, rows, empty) => (rows.length
    ? h("div", { class: "tblwrap" }, h("table", { class: "tbl" }, th(cols), h("tbody", {}, rows)))
    : h("div", { class: "empty" }, empty));
  const save = (name, text, type) => {
    const a = h("a", { href: URL.createObjectURL(new Blob([text], { type })), download: name });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  };

  // ---------------------------------------------------------------- tabs
  function show(name) {
    if (!PANES.includes(name)) name = "overview";
    current = name;
    for (const b of $("#mainTabs").children) b.classList.toggle("on", b.dataset.pane === name);
    for (const p of PANES) $("#pane-" + p).hidden = p !== name;
    try { history.replaceState(null, "", "#" + name); } catch { /* not fatal */ }
    if (name === "pipeline") { resizeChart(); drawChart(); }
    if (name === "stores") { loadStores().catch(fail("#stores")); loadModules().catch(fail("#modules")); }
    if (name === "ledger") { loadLedger().catch(fail("#ledger")); if (can("audit")) loadAudit().catch(fail("#audit")); }
    if (name === "access") loadAccess().catch(fail("#myAccess"));
  }
  const fail = (sel) => (e) => { const box = $(sel); if (box) clear(box).append(h("div", { class: "empty" }, "Could not load: " + e.message)); };

  // ---------------------------------------------------------------- overview: health, grade, organisation
  let org = null;
  async function loadInsights() {
    const d = await (await api("/v1/insights", { quiet: true })).json();
    renderHealth(d); renderVault(d); renderViewers(d);
  }
  function renderHealth(d) {
    const box = clear($("#health"));
    box.append(h("div", { class: "gradebox" },
      h("div", { class: "grade " + d.grade.letter, "aria-label": "Grade " + d.grade.letter }, d.grade.letter),
      h("div", {}, h("b", {}, `Compliance grade: ${d.grade.letter}`), h("div", { class: "mini" }, `${d.grade.note} · average section health ${d.grade.average}/100`))));
    for (const s of d.sections) {
      box.append(h("div", { class: "mrow" }, h("span", {}, s.label), h("b", { style: `color:${scoreColor(s.score)}` }, pct(s.score) + "%"),
        h("div", { class: "bar" }, h("i", { style: `width:${s.score}%;background:${scoreColor(s.score)}` }))));
    }
    box.append(h("div", { class: "mini" }, "Each section starts at 100% and loses points for every unresolved issue that cites it. Resolve an issue and its section recovers."));
  }
  async function loadOrg() {
    if (org) return;
    org = await (await api("/v1/org", { quiet: true })).json();
    const rows = [["Organisation", org.name], ["Data fiduciary", org.data_fiduciary], ["Domain", org.domain], ["Hosting", org.hosting], ["DPO contact", org.dpo_contact],
      ["Data principals", org.data_principals], ["Services reporting", (org.services || []).join(", ") || "none yet"], ["Rules / purposes", `${org.rules} rules · ${org.purposes} declared purposes`]];
    clear($("#org")).append(...rows.filter(([, v]) => v).map(([k, v]) => h("div", { class: "vaultrow" }, h("span", { class: "mini" }, k), h("span", { style: "text-align:right" }, v))));
  }

  // ---------------------------------------------------------------- live pipeline
  const STAGES = [
    { nm: "Ingest", sc: "telemetry", d: "M4 7h16M4 12h16M4 17h10" },
    { nm: "Classify PII", sc: "§8(5)", d: "M16.5 16.5 21 21M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z" },
    { nm: "Purpose & consent", sc: "§4 §6", d: "M9 12l2 2 4-5M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z" },
    { nm: "Retention & erasure", sc: "§8(7)", d: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3.5 2" },
    { nm: "Dashboard", sc: "live flag", d: "M4 12h6l2-7 3 14 2-7h3" },
  ];
  function buildStages() {
    const ns = "http://www.w3.org/2000/svg";
    clear($("#stages")).append(...STAGES.map((s, i) => {
      const svg = document.createElementNS(ns, "svg"); svg.setAttribute("viewBox", "0 0 24 24");
      const p = document.createElementNS(ns, "path"); p.setAttribute("d", s.d); svg.append(p);
      return h("div", { class: "stage", id: "st" + i }, h("div", { class: "gate" }, svg), h("div", { class: "nm" }, s.nm), h("div", { class: "sc" }, s.sc));
    }));
  }
  function flash(i, bad) { const el = $("#st" + i); if (!el) return; el.classList.add(bad ? "hit" : "lit"); setTimeout(() => el.classList.remove("hit", "lit"), 520); }
  function spawn(cls, label) {
    const river = $("#river");
    if (!river || river.querySelectorAll(".packet").length > 14) return;
    const p = h("div", { class: "packet " + cls }, label);
    p.style.top = 6 + Math.random() * 84 + "px"; river.append(p);
    const a = p.animate([{ transform: "translateX(-280px)" }, { transform: `translateX(${river.offsetWidth + 40}px)` }], { duration: 3200 + Math.random() * 1800, easing: "linear" });
    a.onfinish = () => p.remove();
  }

  // throughput: events per second over the last minute, counted from what the server pushes
  const hist = new Array(60).fill(0); let cur = { n: 0, bytes: 0 }, peak = 0, flagged = 0;
  function onEvent(ev, bytes) {
    cur.n++; cur.bytes += bytes || 0;
    if (ev.status === "violation") { flagged++; $("#tpFlag").textContent = flagged; }
    if (current !== "pipeline" || state.paused || document.hidden) return;
    const pillars = new Set((ev.violations || []).map((v) => v.pillar));
    flash(0); setTimeout(() => flash(1, pillars.has("pii_leakage")), 140);
    setTimeout(() => flash(2, pillars.has("purpose_limitation")), 300);
    setTimeout(() => flash(3, pillars.has("retention_erasure")), 460); setTimeout(() => flash(4), 620);
    spawn(pillars.has("pii_leakage") ? "bad" : ev.status === "violation" ? "warn" : "clean", `${ev.service} · ${describe(ev)}`.slice(0, 50));
  }
  const bytesText = (b) => (b > 1048576 ? (b / 1048576).toFixed(1) + " MB" : b > 1024 ? (b / 1024).toFixed(1) + " KB" : b + " B");
  function tick() {
    hist.push(cur.n); hist.shift(); peak = Math.max(peak, cur.n);
    $("#tpNow").textContent = cur.n; $("#tpBytes").textContent = bytesText(cur.bytes); $("#tpPeak").textContent = peak;
    $("#pipeRate").textContent = `${hist.slice(-10).reduce((a, b) => a + b, 0) / 10} events/s (10 s average)`;
    cur = { n: 0, bytes: 0 };
    if (current === "pipeline") drawChart();
  }
  function resizeChart() { const c = $("#tp"); if (c) { c.width = c.clientWidth * 2; c.height = c.clientHeight * 2; } }
  function drawChart() {
    const c = $("#tp"); if (!c || !c.width) return; const g = c.getContext("2d"), w = c.width, hh = c.height;
    const css = getComputedStyle(document.documentElement), accent = css.getPropertyValue("--accent").trim() || "#2bb3c0", line = css.getPropertyValue("--line").trim() || "#26394d";
    g.clearRect(0, 0, w, hh); g.strokeStyle = line; g.lineWidth = 1;
    for (let i = 1; i < 4; i++) { g.beginPath(); g.moveTo(0, (hh / 4) * i); g.lineTo(w, (hh / 4) * i); g.stroke(); }
    const max = Math.max(...hist, 5), step = w / (hist.length - 1), y = (v) => hh - (v / max) * hh * 0.85 - 4;
    g.beginPath(); hist.forEach((v, i) => (i ? g.lineTo(i * step, y(v)) : g.moveTo(0, y(v))));
    g.lineTo(w, hh); g.lineTo(0, hh); g.closePath(); g.globalAlpha = 0.22; g.fillStyle = accent; g.fill(); g.globalAlpha = 1;
    g.beginPath(); hist.forEach((v, i) => (i ? g.lineTo(i * step, y(v)) : g.moveTo(0, y(v)))); g.strokeStyle = accent; g.lineWidth = 2.5; g.stroke();
  }

  function renderVault(d) {
    const v = d.vault, box = clear($("#vault"));
    box.append(
      h("div", { class: "vaultrow" }, h("span", {}, "12-digit candidates seen"), h("b", {}, v.candidates.toLocaleString())),
      h("div", { class: "vaultrow" }, h("span", {}, "Real Aadhaar (Verhoeff-valid)"), h("b", { class: "critical" }, v.valid.toLocaleString())),
      h("div", { class: "vaultrow" }, h("span", {}, "Lookalikes ignored (no false alarm)"), h("b", { class: "ok" }, v.lookalikes.toLocaleString())),
      h("div", { class: "masked" }, v.last_masked ? [h("div", { class: "mini" }, "Last real Aadhaar caught, shown masked:"), h("b", {}, v.last_masked.replace(/^aadhaar:\s*/, "")), h("div", { class: "mini" }, when(v.last_ts))]
        : h("span", { class: "mini" }, "No real Aadhaar number has appeared in telemetry. That is the goal.")),
      h("p", { class: "mini", style: "margin:10px 0 0" }, "A bare 12-digit number is not enough. Each candidate goes through the same Verhoeff checksum UIDAI uses, so random numbers such as order ids are skipped. The raw number is never shown or stored."));
  }

  // ---------------------------------------------------------------- scanner
  const norm = (t) => t.replace(/[\v\f\x1c-\x1e\x85\u2028\u2029]/g, " ");
  async function scanPost(text) { return (await api("/v1/scan", { method: "POST", body: JSON.stringify({ text: norm(text) }) })).json(); }
  function verdict(r) {
    if (!r.total_findings) return h("div", { class: "verdict good" }, "✓ Nothing flagged.", r.aadhaar.lookalikes ? ` ${r.aadhaar.lookalikes} twelve-digit number(s) failed the Verhoeff check, so they were skipped as false positives.` : " This text looks log-safe.");
    const types = Object.entries(r.by_type).map(([t, n]) => `${n} ${t}`).join(", ");
    return h("div", { class: "verdict bad" }, h("b", {}, `⚠ ${r.total_findings} sensitive value(s) found: ${types}.`),
      " Under DPDPA Sec. 8(5) they should not reach a log or file as they are. ", ...r.fixes.map((f) => h("div", { style: "margin-top:6px" }, h("b", {}, `${f.type}: `), f.remediation)));
  }
  async function scanPasted() {
    const text = $("#scanIn").value, out = clear($("#scanOut"));
    if (!text.trim()) return;
    try {
      const r = await scanPost(text), lines = norm(text).split(/\r\n|\r|\n/), by = {};
      for (const f of r.findings) (by[f.line] ||= []).push(f);
      lines.forEach((ln, i) => {
        const row = h("div", {}); let pos = 0;
        for (const f of (by[i + 1] || []).sort((a, b) => a.start - b.start)) {
          row.append(ln.slice(pos, f.start), h("span", { class: "hit", title: `${f.type} · ${f.severity} · ${f.clause || ""}` }, `[${f.type.toUpperCase()} ${f.masked}]`)); pos = f.end;
        }
        row.append(ln.slice(pos)); out.append(row);
      });
      out.append(verdict(r));
    } catch (e) { out.append(h("div", { class: "verdict bad" }, e.message)); }
  }
  function reportText(name, r) {
    const L = ["DPDPA COMPLIANCE REPORT", `generated: ${new Date().toISOString()}`, `file scanned: ${name}`, `lines scanned: ${r.lines}`, `flagged lines: ${r.flagged_lines}`,
      `critical: ${r.severity.critical}   high: ${r.severity.high}   medium: ${r.severity.medium}`, `real aadhaar (verhoeff-valid): ${r.aadhaar.valid}`, `lookalike numbers ignored: ${r.aadhaar.lookalikes}`,
      "", "- findings (values masked) -"];
    L.push(...(r.findings.length ? r.findings.map((f) => `line ${f.line} [${f.severity.toUpperCase()}] ${f.type} ${f.masked}  ${f.clause || ""}`) : ["no sensitive values found: this file looks log-safe"]));
    if (r.truncated) L.push(`... and ${r.total_findings - r.findings.length} more`);
    if (r.fixes.length) L.push("", "- recommended fixes -", ...r.fixes.map((f) => `${f.type}: ${f.remediation}`));
    L.push("", "Automated technical findings for operator guidance, not legal advice.");
    return L.join("\n");
  }
  async function scanFile(file) {
    const rep = clear($("#freport")), prog = $("#fprog"), bar = prog.firstChild;
    if (file.size > 2_000_000) { rep.append(h("div", { class: "verdict bad" }, "That file is larger than 2 MB.")); return; }
    $("#fname").textContent = `${file.name} · ${(file.size / 1024).toFixed(1)} KB`; prog.hidden = false; bar.style.width = "55%";
    try {
      const content = await file.text(), r = await scanPost(content); bar.style.width = "100%";
      const text = reportText(file.name, r), stat = (l, v, c) => h("div", {}, l, h("b", { class: c || "" }, String(v)));
      rep.append(
        h("div", { class: "rstat" }, stat("Lines scanned", r.lines), stat("Flagged lines", r.flagged_lines, r.flagged_lines ? "critical" : "ok"), stat("Critical", r.severity.critical, "critical"), stat("Real Aadhaar", r.aadhaar.valid, "critical")),
        h("div", { class: "flist" }, r.findings.length ? r.findings.slice(0, 25).map((f) => h("div", { class: f.severity === "critical" ? "critical" : "" }, `line ${f.line}: ${f.type} ${f.masked} [${f.severity}]`)) : h("div", {}, "no sensitive values found: this file looks log-safe")),
        h("textarea", { readonly: true, style: "margin-top:10px;min-height:120px", "aria-label": "Report text" }, text),
        h("div", { class: "btnrow" },
          h("button", { class: "sm", onclick: (e) => { navigator.clipboard?.writeText(text); e.target.textContent = "✓ Copied"; } }, "⧉ Copy"),
          h("button", { class: "sm", onclick: () => window.open(URL.createObjectURL(new Blob([text], { type: "text/plain" })), "_blank") }, "↗ Open in new tab"),
          h("button", { class: "sm primary", onclick: () => save(`dpdpa-report-${file.name.replace(/\W+/g, "_")}-${Date.now()}.txt`, text, "text/plain") }, "⬇ Download .txt"),
          can("import") ? h("button", { class: "sm", title: "Analyse the file with the live rules so its findings appear in the feed and ledger", onclick: async (e) => {
            e.target.disabled = true;
            try { const o = await (await api("/v1/import", { method: "POST", body: JSON.stringify({ filename: file.name, content, kind: "auto", service: null, env: "prod", purpose: null, scan_values: true }) })).json(); e.target.textContent = `✓ ${o.accepted} events sent to the dashboard`; }
            catch (er) { e.target.textContent = er.message; }
          } }, "Send to dashboard") : null));
    } catch (e) { rep.append(h("div", { class: "verdict bad" }, e.message)); }
    setTimeout(() => { prog.hidden = true; bar.style.width = "0"; }, 600);
  }

  // ---------------------------------------------------------------- data stores and detection modules
  async function loadStores() {
    const rows = await (await api("/v1/stores")).json();
    clear($("#stores")).append(table(["Store", "Service", "Personal-data columns", "Retention label", "Sensitive columns in plaintext", "State"],
      rows.map((r) => h("tr", {},
        h("td", {}, h("b", {}, r.table)), h("td", {}, r.service),
        h("td", {}, r.pii_columns.length ? r.pii_columns.join(", ") : "none"),
        h("td", { class: r.pii_columns.length && !r.retention ? "no" : "yes" }, !r.pii_columns.length ? "n/a" : r.retention ? "✓ declared" : "✗ missing"),
        h("td", { class: r.plaintext_sensitive.length ? "no" : "yes" }, r.plaintext_sensitive.length ? "✗ " + r.plaintext_sensitive.join(", ") : "✓ none"),
        h("td", {}, h("span", { class: "pill " + (r.status === "violation" ? r.risk_level : "compliant") }, r.status === "violation" ? r.risk_level : "compliant")))),
      "No schema has been reported yet. A monitored service sends its database layout when it starts."));
  }
  async function loadModules() {
    const [rules, model] = await Promise.all([api("/v1/rules").then((r) => r.json()), api("/v1/model", { quiet: true }).then((r) => r.json()).catch(() => null)]);
    const on = rules.filter((r) => r.enabled).length;
    $("#modNote").textContent = `${on} of ${rules.length} rules active` + (can("configure") ? "" : " · switching rules needs an administrator");
    const box = clear($("#modules")), PIL = { pii_leakage: "Unmasked PII & leakage", purpose_limitation: "Purpose limitation & consent", retention_erasure: "Retention & erasure" };
    for (const [pillar, label] of Object.entries(PIL)) {
      box.append(h("div", { class: "sect" }, label));
      for (const r of rules.filter((x) => x.pillar === pillar)) {
        const t = h("button", { class: "toggle" + (r.enabled ? " on" : ""), role: "switch", "aria-checked": String(r.enabled), "aria-label": `${r.title}: ${r.enabled ? "on" : "off"}`, disabled: !can("configure"),
          title: can("configure") ? "Switch this rule on or off" : "Only an administrator can switch rules", onclick: async () => {
            if (r.enabled && !confirm(`Switch off "${r.title}"? Events will no longer be checked for it until it is switched back on. This is recorded in the audit trail.`)) return;
            try { await api(`/v1/rules/${r.id}/enabled`, { method: "POST", body: JSON.stringify({ enabled: !r.enabled }) }); loadModules(); } catch (e) { alert(e.message); }
          } }, h("i"));
        box.append(h("div", { class: "modrow" }, h("div", {}, h("div", { class: "nm" }, r.title), h("div", { class: "ds" }, `${r.id} · ${r.clause} · `, h("span", { class: SEV[r.severity] }, r.severity))),
          h("div", { class: "mini", style: "text-align:right" }, h("b", { style: "color:var(--text)" }, r.hits.toLocaleString()), " findings"), t));
      }
    }
    if (model) {
      const m = model.model;
      box.append(h("div", { class: "sect" }, "Learned signals (measured, not assumed)"),
        h("div", { class: "modrow" }, h("div", {}, h("div", { class: "nm" }, "Online leak model"), h("div", { class: "ds" }, `${m.samples.toLocaleString()} live events learned · precision ${pct(m.precision * 100)}% · recall ${pct(m.recall * 100)}% · F1 ${pct(m.f1 * 100)}% against the rules`)),
          h("span", { class: "pill" }, m.trusted ? "trusted" : "warming up"), h("span", {})),
        h("div", { class: "modrow" }, h("div", {}, h("div", { class: "nm" }, "Drift monitor"), h("div", { class: "ds" }, `${model.drift.alerts} alert(s) so far; learns each service's normal share of personal data`)), h("span", { class: "pill" }, "learning"), h("span", {})));
    }
  }

  // ---------------------------------------------------------------- ledger and audit
  async function loadLedger() {
    const rows = await (await api("/v1/ledger?limit=200")).json();
    clear($("#ledger")).append(table(["Time", "Service", "Finding", "DPDPA clause", "Risk", "Evidence (masked)", "Issue"],
      rows.map((r) => h("tr", {}, h("td", { class: "t" }, when(r.ts)), h("td", {}, r.service, r.group ? h("div", { class: "mini" }, r.group) : null), h("td", {}, h("b", {}, r.title), h("div", { class: "mini" }, r.rule_id)),
        h("td", {}, r.clause.replace("DPDPA ", "")), h("td", {}, h("span", { class: "pill " + r.risk_level }, `${r.risk_level} ${r.score}`)),
        h("td", {}, h("div", { class: "chips" }, r.evidence.slice(0, 3).map((x) => h("span", { class: "chip" }, x)))), h("td", {}, r.issue_status))),
      "No findings yet."));
  }
  async function loadAudit() {
    $("#auditCard").hidden = false;
    const rows = await (await api("/v1/audit?limit=100")).json();
    clear($("#audit")).append(table(["When", "Who", "Role", "Action", "Detail"],
      rows.map((r) => h("tr", {}, h("td", { class: "t" }, when(r.at)), h("td", {}, r.actor || "-"), h("td", {}, r.role || "-"),
        h("td", {}, h("span", { class: "pill " + (r.action === "denied" || r.action === "login_failed" ? "high" : "") }, r.action)), h("td", { class: "mini" }, r.detail || ""))),
      "Nothing recorded yet."));
  }

  // ---------------------------------------------------------------- access control
  function renderViewers(d) {
    const box = $("#viewers"); if (!box) return;
    clear(box).append(h("div", { class: "vaultrow" }, h("span", {}, "Dashboards connected right now"), h("b", {}, String(d.viewers))),
      h("p", { class: "mini", style: "margin:10px 0 0" }, "Counted from live connections to the server, so it is real. A website cannot see other applications on your computer, only its own connected sessions."));
  }
  async function loadAccess() {
    const [m] = await Promise.all([api("/v1/auth/roles").then((r) => r.json()), loadInsights().catch(() => {})]);
    const mine = new Set(me.permissions || []);
    clear($("#myAccess")).append(
      h("div", { class: "vaultrow" }, h("span", {}, "Signed in as"), h("b", {}, me.user || "(no account: open or API-key access)")),
      h("div", { class: "vaultrow" }, h("span", {}, "Role"), h("b", {}, me.label || me.role)),
      h("div", { class: "kv" }, "You can"), h("div", { class: "chips" }, m.capabilities.filter((c) => mine.has(c.key)).map((c) => h("span", { class: "chip", title: c.label }, c.key))),
      h("div", { class: "kv" }, "You cannot"), h("div", { class: "chips" }, m.capabilities.filter((c) => !mine.has(c.key)).map((c) => h("span", { class: "chip", style: "opacity:.6", title: c.label }, c.key)) || ""),
      h("p", { class: "mini", style: "margin:10px 0 0" }, "These limits are enforced by the server on every request. Hiding a button is only a convenience: calling the API directly with this account is refused too, and the refusal is written to the audit trail."));
    const cols = [...m.roles.map((r) => ({ id: r.role, label: r.label, perms: new Set(r.permissions) })), { id: "service", label: "API key (machine)", perms: new Set(m.api_key) }];
    const mineCol = me.role === "admin" && !me.user ? "service" : me.role;
    clear($("#matrix")).append(table(["Capability", ...cols.map((c) => c.label)],
      m.capabilities.map((c) => h("tr", {}, h("td", {}, h("b", {}, c.key), h("div", { class: "mini" }, c.label)),
        ...cols.map((col) => h("td", { class: col.id === mineCol ? "me-col" : "" }, col.perms.has(c.key) ? h("span", { class: "yes" }, "✓") : h("span", { class: "mini" }, "-"))))), ""),
      h("p", { class: "mini", style: "margin:10px 0 0" }, "The highlighted column is you. Separation of duties: the compliance tool has its own accounts, so the company's staff cannot quietly edit what the monitor reports."));
    if (can("users")) {
      $("#accountsCard").hidden = false;
      const users = await (await api("/v1/auth/users")).json();
      clear($("#accounts")).append(table(["Account", "Role"], users.map((u) => h("tr", {}, h("td", {}, h("b", {}, u.user)), h("td", {}, u.label))), "No accounts."));
    }
  }

  // ---------------------------------------------------------------- ticker, pause, breach
  const TIPS = ["§6: consent must be free, specific, informed and unambiguous", "§8(7): erase personal data once its purpose is served or consent is withdrawn",
    "§8(6): tell the Board and every affected person if a breach happens", "§5: the notice must say what you collect and why", "§9: children's data needs verifiable parental consent",
    "Penalties can reach Rs 250 crore for failing to keep reasonable security safeguards (see the DPDP Act Schedule)"];
  function ticker() {
    const recent = (state.events || []).filter((e) => e.status === "violation").slice(0, 3).map((e) => `latest: ${e.violations[0].title} (${e.service})`);
    clear($("#ticker")).append(...[...recent, ...TIPS].map((m) => h("span", {}, h("b", {}, "◆ "), m)));
  }
  async function initButtons() {
    $("#btnPause").onclick = (e) => {
      state.paused = !state.paused; e.target.textContent = state.paused ? "▶ Resume" : "⏸ Pause";
      $("#connText").textContent = state.paused ? "paused" : "live";
      if (!state.paused) { renderFeed(); scheduleRefresh(); }
    };
    if (!can("simulate")) return;
    if (state.offline) {   // offline mode has its own datasets: "Try a breach" replays the leaky ones
      $("#btnBreach").hidden = false;
      $("#btnBreach").onclick = () => ["log-leaks", "purpose-consent"].forEach((g, i) => setTimeout(() => api(`/v1/offline/run/${g}`, { method: "POST" }).catch(() => {}), i * 300));
      return;
    }
    let scenarios; try { scenarios = await (await api("/v1/demo/scenarios", { quiet: true })).json(); } catch { return; }
    const bad = scenarios.filter((s) => s.kind === "bad");
    $("#btnBreach").hidden = !bad.length;
    $("#btnBreach").onclick = () => bad.sort(() => Math.random() - 0.5).slice(0, 4).forEach((s, i) => setTimeout(() => api(`/v1/demo/scenario/${s.name}`, { method: "POST" }).catch(() => {}), i * 400));
  }

  function init() {
    for (const b of $("#mainTabs").children) b.onclick = () => show(b.dataset.pane);
    buildStages(); resizeChart(); window.addEventListener("resize", () => { resizeChart(); drawChart(); });
    $("#scanBtn").onclick = scanPasted; $("#scanClear").onclick = () => { $("#scanIn").value = ""; clear($("#scanOut")); };
    const drop = $("#fdrop"), input = $("#fscanIn");
    drop.onclick = () => input.click(); drop.onkeydown = (k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); input.click(); } };
    input.onchange = (e) => e.target.files[0] && scanFile(e.target.files[0]);
    for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); });
    for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); });
    drop.addEventListener("drop", (e) => e.dataTransfer.files[0] && scanFile(e.dataTransfer.files[0]));
    $("#ledgerCsv").onclick = async () => { try { save("dpdpa-ledger.csv", await (await api("/v1/ledger.csv")).text(), "text/csv"); } catch (e) { alert(e.message); } };
    initButtons();
    loadOrg().catch(() => {}); loadInsights().catch(() => {});
    setInterval(() => loadInsights().catch(() => {}), 6000); setInterval(tick, 1000); setInterval(ticker, 20000); ticker();
    show(PANES.includes(location.hash.slice(1)) ? location.hash.slice(1) : "overview");
  }
  // Offline mode: the server was reset to zero, so clear the counters this tab was keeping.
  function reset() {
    hist.fill(0); cur = { n: 0, bytes: 0 }; peak = 0; flagged = 0;
    for (const id of ["#tpNow", "#tpPeak", "#tpFlag"]) { const el = $(id); if (el) el.textContent = "0"; }
    loadInsights().catch(() => {});
    if (current === "ledger") loadLedger().catch(() => {});
  }
  return { init, onEvent, reset };
})();

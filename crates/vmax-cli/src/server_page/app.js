// V-max Server web app: the host for the shared chat view (chat.js, the same one VS Code uses).
// chat.js talks to its host with postMessage-style messages; here the host speaks JSON-RPC to the
// person's sandboxed `vmax serve` through the server's WebSocket relay. Text from the server is
// always inserted as text, never as HTML.
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);

  // ── small helpers ──
  async function api(method, path, body) {
    const r = await fetch(path, {
      method,
      headers: body !== undefined ? { "content-type": "application/json", "x-vmax": "1" } : { "x-vmax": "1" },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: "same-origin",
    });
    if (r.status === 401) { location.href = "/login"; throw new Error("signed out"); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error((d.error && d.error.message) || d.error || "HTTP " + r.status);
    return d;
  }
  function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") e.className = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat()) if (k != null && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
    return e;
  }
  // replaceChildren with nested lists and empty slots allowed.
  function put(el, ...kids) {
    el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
    return el;
  }
  function ago(t) {
    const s = Date.now() / 1000 - t;
    if (s < 60) return "now";
    if (s < 3600) return Math.floor(s / 60) + " min";
    if (s < 86400) return Math.floor(s / 3600) + " h";
    return Math.floor(s / 86400) + " d";
  }
  function toast(text) {
    const t = h("div", { class: "toast", role: "status" }, text);
    document.body.append(t);
    setTimeout(() => t.remove(), 3000);
  }
  function banner(text, bad) {
    const b = $("banner");
    b.hidden = !text;
    b.textContent = text || "";
    b.classList.toggle("bad", !!bad);
  }

  // ── the chat view's host channel ──
  let viewReady = false;
  const queue = [];
  function toView(m) {
    if (!viewReady) { queue.push(m); return; }
    window.dispatchEvent(new MessageEvent("message", { data: m }));
  }
  window.acquireVsCodeApi = () => ({
    postMessage: (m) => { fromView(m).catch((e) => toView({ type: "error", text: e.message || String(e) })); },
    getState: () => null,
    setState: () => {},
  });

  // The welcome screen, to show again for each new chat (the view's "clear" removes it).
  const welcome = $("empty").cloneNode(true);
  function showWelcome() {
    const w = welcome.cloneNode(true);
    for (const b of w.querySelectorAll(".ex")) {
      b.addEventListener("click", () => {
        const input = $("input");
        input.value = b.textContent;
        input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      });
    }
    $("log").append(w);
  }

  // ── state ──
  let me = null;
  let project = "";
  try { project = localStorage.getItem("vmax.project") || ""; } catch (e) { /* storage blocked */ }
  let sessionId = null;
  let currentModel = null;
  let mode = "default";
  let conversations = [];
  let live = new Set();
  const trusted = new Set();
  let starting = null;

  // ── WebSocket JSON-RPC ──
  let ws = null, opened = null, nextId = 1, retry = 0;
  const calls = new Map();
  function connect() {
    opened = new Promise((resolve, reject) => {
      ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
      ws.onopen = () => { retry = 0; banner(""); resolve(); };
      ws.onerror = () => reject(new Error("could not connect"));
      ws.onmessage = (e) => { let m; try { m = JSON.parse(e.data); } catch (x) { return; } onRpc(m); };
      ws.onclose = () => {
        for (const c of calls.values()) c.reject(new Error("connection lost"));
        calls.clear();
        ws = null;
        if (sessionId) banner("Reconnecting…");
        const wait = Math.min(15000, 500 * 2 ** retry++);
        setTimeout(() => { connect(); opened.then(reattach).catch(() => {}); }, wait);
      };
    });
    opened.catch(() => {});
    return opened;
  }
  async function call(method, params) {
    if (!ws || ws.readyState !== WebSocket.OPEN) await opened;
    return new Promise((resolve, reject) => {
      const id = nextId++;
      calls.set(id, { resolve, reject });
      ws.send(JSON.stringify({ jsonrpc: "2.0", id, method, params: params || {} }));
    });
  }
  function onRpc(m) {
    if (m.id != null && calls.has(m.id)) {
      const c = calls.get(m.id);
      calls.delete(m.id);
      if (m.error) { const e = new Error(m.error.message); e.data = m.error.data; c.reject(e); } else c.resolve(m.result);
      return;
    }
    const p = m.params || {};
    switch (m.method) {
      case "server/hello": live = new Set((p.sessions || []).map((s) => s.sessionId)); renderConvs(); break;
      case "server/error": banner(p.message, true); break;
      case "server/runnerStopped":
        live.clear();
        if (sessionId) toView({ type: "stopped", text: "your session on the server ended (" + (p.reason || "stopped") + ")" });
        sessionId = null;
        renderConvs();
        break;
      case "server/sessionStarted": live.add(p.sessionId); loadConvs(); break;
      case "server/answered":
        toView({ type: "approvalDone", requestId: p.requestId, decision: (p.answer && (p.answer.decision || p.answer.mode)) || "answered" });
        break;
      default:
        if (!p.sessionId || p.sessionId !== sessionId) return;
        onNotification(m.method, p);
    }
  }
  function onNotification(method, p) {
    switch (method) {
      case "session/event":
        toView({ type: "event", event: p.event });
        if (p.event.type === "usage" || p.event.type === "done") refreshStatus();
        if (p.event.type === "done") { loadConvs(); loadMe(); }
        break;
      case "session/output": toView({ type: "output", text: p.text }); break;
      // No side-by-side diff editor on the web; the card's inline diff stays.
      case "approval/request": toView({ type: "approval", req: Object.assign({}, p, { files: undefined }) }); break;
      case "plan/request": toView({ type: "plan", req: p }); break;
      case "confirm/request": toView({ type: "confirm", req: p }); break;
      case "session/focus": toView({ type: "notice", text: "Now talking to " + p.agent }); break;
      case "session/exitRequested": newChat(); break;
    }
  }
  let statusTimer = null;
  function refreshStatus() {
    if (statusTimer) return;
    statusTimer = setTimeout(async () => {
      statusTimer = null;
      if (!sessionId) return;
      try {
        const s = await call("session/status", { sessionId });
        toView({ type: "stats", stats: s });
        if (s.reasoning) toView({ type: "reasoning", reasoning: s.reasoning });
      } catch (e) { /* closed */ }
    }, 300);
  }

  // ── sessions ──
  async function start(resume) {
    if (starting) return starting;
    starting = (async () => {
      toView({ type: "clear" });
      toView({ type: "starting" });
      const params = { project, permissionMode: mode };
      if (resume) params.resume = resume;
      if (trusted.has(project)) params.trustProject = true;
      let s;
      try {
        s = await call("session/create", params);
      } catch (e) {
        sessionId = null;
        toView({ type: "error", text: e.message });
        throw e;
      }
      sessionId = s.sessionId;
      currentModel = s.model;
      setHash();
      toView({ type: "session", info: s, mode });
      toView({ type: "model", model: s.model });
      if (resume) {
        const hist = await call("session/history", { sessionId });
        toView({ type: "history", messages: hist.messages });
      }
      for (const w of s.warnings || []) toView({ type: "notice", text: w });
      if (s.projectSettingsUntrusted) toView({ type: "trustPrompt" });
      refreshStatus();
      renderConvs();
    })();
    try { await starting; } finally { starting = null; }
  }
  // Open a conversation: join it if it is running, otherwise resume it.
  async function open(id) {
    closeSide();
    if (id === sessionId) return;
    const c = conversations.find((x) => x.id === id);
    if (c && c.project !== project) setProject(c.project, false);
    if (live.has(id)) {
      sessionId = id;
      setHash();
      toView({ type: "clear" });
      const hist = await call("session/history", { sessionId: id });
      toView({ type: "history", messages: hist.messages });
      const st = await call("session/status", { sessionId: id });
      toView({ type: "stats", stats: st });
      if (st.reasoning) toView({ type: "reasoning", reasoning: st.reasoning });
      renderConvs();
      return;
    }
    await start(id);
  }
  // A new chat starts its session with the first message.
  async function newChat() {
    closeSide();
    sessionId = null;
    setHash();
    renderConvs();
    toView({ type: "clear" });
    showWelcome();
    if (me) toView({ type: "model", model: currentModel || me.default_model });
  }
  async function reattach() {
    // After a reconnect: the session may still be running on the server.
    if (sessionId && live.has(sessionId)) {
      toView({ type: "clear" });
      const hist = await call("session/history", { sessionId });
      toView({ type: "history", messages: hist.messages });
    } else if (sessionId) {
      const id = sessionId;
      sessionId = null;
      await start(id).catch(() => {});
    }
  }
  function setHash() {
    history.replaceState(null, "", sessionId ? "#c=" + encodeURIComponent(sessionId) : location.pathname);
  }

  // ── messages from the chat view ──
  async function fromView(m) {
    switch (m.type) {
      case "ready":
        viewReady = true;
        for (const q of queue.splice(0)) window.dispatchEvent(new MessageEvent("message", { data: q }));
        await boot();
        break;
      case "send":
        if (!sessionId) await start();
        toView({ type: "user", text: m.text });
        await call("session/send", { sessionId, text: m.text });
        break;
      case "approval":
        await call("approval/respond", { requestId: m.requestId, decision: m.decision, feedback: m.feedback });
        toView({ type: "approvalDone", requestId: m.requestId, decision: m.decision });
        break;
      case "plan": await call("plan/respond", { requestId: m.requestId, mode: m.mode }); break;
      case "confirm": await call("confirm/respond", { requestId: m.requestId, yes: m.yes }); break;
      case "interrupt": if (sessionId) await call("session/interrupt", { sessionId }); break;
      case "setMode": {
        const allowed = (me && me.allowed_modes) || ["default"];
        if (!allowed.includes(m.mode)) {
          toView({ type: "notice", text: "That mode is turned off on this server." });
          toView({ type: "mode", mode });
          break;
        }
        mode = m.mode;
        if (sessionId) await call("session/setMode", { sessionId, mode });
        toView({ type: "mode", mode });
        break;
      }
      case "pickModel": await pickModel(); break;
      case "pickEffort": if (!sessionId) await start(); await pickEffort(); break;
      case "newChat": await newChat(); break;
      case "history": openSide(); break;
      case "files": {
        const r = await api("GET", "/api/files?project=" + encodeURIComponent(project) + "&q=" + encodeURIComponent(m.query || ""));
        toView({ type: "files", query: m.query, items: r.items });
        break;
      }
      case "commands": {
        const r = await call("commands/list", { project });
        toView({ type: "commands", items: r.commands });
        break;
      }
      case "image": {
        const r = await api("POST", "/api/upload", { mime: m.mime, data: m.data });
        toView({ type: "insert", text: "@" + r.path + " " });
        break;
      }
      case "trust":
        trusted.add(project);
        await start(sessionId || undefined);
        break;
      case "reviewSettings":
        toView({ type: "notice", text: "The project's settings are in .vmax/settings.json inside the project folder. Ask V-max to show them." });
        break;
      case "openUrl":
        if (/^https:\/\//.test(m.url)) window.open(m.url, "_blank", "noopener,noreferrer");
        break;
      case "openDiff":
      case "openFile":
      case "toggleContext":
      case "signin":
        break;
    }
  }

  // ── pickers (dialogs) ──
  function dialog(title, ...body) {
    const d = $("dialog");
    put(d, h("h2", {}, title), body);
    $("modal").hidden = false;
    const first = d.querySelector("button, input, select, textarea");
    if (first) first.focus();
    return d;
  }
  function closeDialog() { $("modal").hidden = true; $("dialog").replaceChildren(); $("input").focus(); }
  $("modal").addEventListener("click", (e) => { if (e.target === $("modal")) closeDialog(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("modal").hidden) { e.stopPropagation(); closeDialog(); } }, true);

  function pickList(title, items, onPick) {
    const list = h("div", { class: "pick", role: "listbox" },
      items.map((it) => h("button", { class: it.on ? "on" : "", role: "option", onclick: () => { closeDialog(); onPick(it); } },
        h("span", {}, it.label), it.description ? h("span", { class: "d" }, it.description) : null)));
    dialog(title, list);
  }

  async function pickModel() {
    const r = await call("models/list");
    const allowed = (me && me.allowed_models) || [];
    const ok = (id) => !allowed.length || allowed.some((a) => id.startsWith(a));
    const items = r.suggested.filter((x) => ok(x.id)).map((x) => ({ label: x.id, description: x.label, on: x.id === currentModel }));
    items.push({ label: "Other…", description: "any provider/model the server allows", other: true });
    pickList("Model (now " + (currentModel || "default") + ")", items, (it) => {
      if (it.other) {
        const input = h("input", { value: currentModel || "", "aria-label": "provider/model" });
        const go = async () => { const v = input.value.trim(); closeDialog(); if (v) await setModel(v); };
        input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
        dialog("Model", input, h("div", { class: "row note" }, h("button", { class: "btn", onclick: go }, "Use this model")));
        return;
      }
      setModel(it.label);
    });
  }
  async function setModel(id) {
    if (!sessionId) await start();
    await call("session/send", { sessionId, text: "/model " + id });
    currentModel = id;
    toView({ type: "model", model: id });
  }

  async function pickEffort() {
    if (!sessionId) return;
    const now = (await call("session/status", { sessionId })).reasoning || {};
    const items = [
      { label: "Default", description: "the model decides", set: { effort: "default", thinking: "auto" } },
      { label: "Low", description: "fast; little or no thinking", set: { effort: "low" } },
      { label: "Medium", set: { effort: "medium" } },
      { label: "High", set: { effort: "high" } },
      { label: "Extra high", description: "xhigh", set: { effort: "xhigh" } },
      { label: "Max", description: "deepest reasoning, slowest", set: { effort: "max" } },
      { label: "Thinking off", description: "no reasoning step", set: { thinking: "off" } },
      { label: now.show === false ? "Show thinking" : "Hide thinking", description: "the model still thinks either way", set: { show: now.show === false } },
    ];
    pickList("Reasoning (now " + (now.label || "default") + ")", items, async (it) => {
      const params = Object.assign({ sessionId }, it.set);
      if (it.set.effort && it.set.effort !== "default" && now.thinking === "off") params.thinking = "auto";
      try {
        const r = await call("session/setReasoning", params);
        toView({ type: "reasoning", reasoning: r });
      } catch (e) { toast(e.message); }
    });
  }

  // ── settings dialog ──
  function settings() {
    const u = me.user;
    const parts = [
      h("p", {}, h("b", {}, u.name || u.username), " ", h("span", { class: "muted" }, "(" + u.username + ", " + u.role + ")")),
    ];
    if (u.key_mode === "own") {
      parts.push(h("h3", {}, "Your API keys"),
        h("p", { class: "muted note" }, "Your account uses your own keys. They are stored encrypted on the server and never enter your sandbox."));
      for (const p of me.providers) {
        const have = (me.keys || []).find((k) => k.provider === p);
        const input = h("input", { type: "password", placeholder: have ? "stored " + have.hint : "paste a key", "aria-label": p + " key", autocomplete: "off" });
        const save = h("button", { class: "btn small", onclick: async () => {
          try { await api("PUT", "/api/me/keys/" + encodeURIComponent(p), { key: input.value }); toast("Saved the " + p + " key"); await loadMe(); settings(); } catch (e) { toast(e.message); }
        } }, "Save");
        const del = have ? h("button", { class: "btn ghost small", onclick: async () => { await api("DELETE", "/api/me/keys/" + encodeURIComponent(p)); await loadMe(); settings(); } }, "Remove") : null;
        parts.push(h("div", { class: "row note" }, h("span", { class: "muted" }, p), input, save, del));
      }
    } else {
      const b = me.budget || {};
      parts.push(h("h3", {}, "Model access"),
        h("p", { class: "muted" }, "Your organisation provides the API keys. " +
          (b.limit_usd != null ? "This month: $" + b.spent_usd.toFixed(2) + " of $" + b.limit_usd.toFixed(2) + "." : "This month: $" + (b.spent_usd || 0).toFixed(2) + ".")));
    }
    // Git: each person's own token per host, used by the server's Git proxy.
    const gitBox = h("div", {}, h("p", { class: "muted note" }, "Loading…"));
    parts.push(h("h3", {}, "Git"), h("p", { class: "muted note" },
      "Connect your own account so V-max can clone and push with your access. Tokens stay on the server; the agent never sees them."), gitBox);
    api("GET", "/api/me/git").then((r) => {
      put(gitBox, r.hosts.map((g) => {
        const input = h("input", { type: "password", autocomplete: "off", placeholder: g.connected ? "replace token" : "personal access token", "aria-label": g.host + " token" });
        const msg = h("span", { class: "err" });
        const save = h("button", { class: "btn small", onclick: async () => {
          msg.textContent = "";
          try { const x = await api("PUT", "/api/me/git/" + encodeURIComponent(g.host), { token: input.value }); toast("Connected " + g.host + " " + x.hint); settings(); } catch (e) { msg.textContent = e.message; }
        } }, g.connected ? "Replace" : "Connect");
        const del = g.connected ? h("button", { class: "btn ghost small", onclick: async () => { await api("DELETE", "/api/me/git/" + encodeURIComponent(g.host)); settings(); } }, "Disconnect") : null;
        const help = g.kind === "github"
          ? "Fine-grained token with Contents: read and write"
          : "Token with read_repository and write_repository";
        return h("div", { class: "note" },
          h("div", { class: "row" }, h("b", {}, g.host), g.connected ? h("span", { class: "tag on" }, g.connected) : h("span", { class: "muted" }, "not connected")),
          h("div", { class: "row" }, input, save, del), h("div", { class: "muted note-inline" }, help), msg);
      }));
    }).catch((e) => put(gitBox, h("p", { class: "err" }, e.message)));

    // Terminals signed in with `vmax login --server`.
    const termBox = h("div", {});
    parts.push(h("h3", {}, "Terminal"), termBox);
    api("GET", "/api/me/terminals").then((r) => {
      put(termBox,
        h("p", { class: "muted note" }, "To use V-max in a terminal on your computer with the company's models, run:"),
        h("p", {}, h("code", {}, r.command)),
        r.terminals.length ? r.terminals.map((t) => h("div", { class: "row note" },
          h("span", {}, t.name), h("span", { class: "muted note-inline" }, "last used " + (t.last_used ? ago(t.last_used) + " ago" : "never")),
          h("button", { class: "btn ghost small", onclick: async () => { await api("DELETE", "/api/me/terminals/" + t.id); settings(); } }, "Revoke"))) : null);
    }).catch(() => {});

    // API keys for programs (API v1): made here, shown once.
    const keyBox = h("div", {});
    parts.push(h("h3", {}, "API keys"), keyBox);
    const scopes = ["read"].concat(me.can_run ? ["run"] : [], me.admin ? ["admin"] : []);
    const showKeys = (made) => api("GET", "/api/v1/api-keys").then((r) => {
      const name = h("input", { placeholder: "What it is for", maxlength: "80", "aria-label": "Key name" });
      const boxes = scopes.map((s) => { const c = h("input", { type: "checkbox", value: s }); c.checked = s !== "admin"; return h("label", { class: "check" }, c, s); });
      const days = h("select", { "aria-label": "Expires" }, h("option", { value: "30" }, "30 days"), h("option", { value: "90" }, "90 days"),
        h("option", { value: "365" }, "1 year"), h("option", { value: "" }, "never"));
      days.value = "90";
      const msg = h("span", { class: "err" });
      const make = h("button", { class: "btn small", onclick: async () => {
        msg.textContent = "";
        try {
          const k = await api("POST", "/api/v1/api-keys", { name: name.value.trim(),
            scopes: boxes.map((l) => l.querySelector("input")).filter((c) => c.checked).map((c) => c.value),
            expires_days: days.value ? Number(days.value) : null });
          showKeys(k);
        } catch (e) { msg.textContent = e.message; }
      } }, "Create key");
      put(keyBox,
        h("p", { class: "muted note" }, "For scripts, CI and SDKs using the V-max Server API. A key acts as you, within its scopes. See /api/v1/openapi.json."),
        made ? h("div", { class: "panel" }, h("p", {}, h("b", {}, "Copy this key now: it is shown only once.")),
          h("p", {}, h("code", { class: "secret" }, made.key)),
          h("button", { class: "btn small", onclick: async () => {
            try { await navigator.clipboard.writeText(made.key); toast("Key copied"); } catch (e) { toast("Select the key and copy it"); }
          } }, "Copy")) : null,
        r.data.map((k) => h("div", { class: "row note" },
          h("span", {}, k.name), h("code", {}, k.prefix + "…"), h("span", { class: "muted note-inline" }, k.scopes.join(", ") +
            (k.expires ? " · expires " + new Date(k.expires * 1000).toLocaleDateString() : "") + " · last used " + (k.last_used ? ago(k.last_used) + " ago" : "never")),
          h("button", { class: "btn ghost small", onclick: async () => { await api("DELETE", "/api/v1/api-keys/" + k.id); showKeys(); } }, "Revoke"))),
        h("div", { class: "row note" }, name, boxes, days, make), msg);
    }).catch((e) => put(keyBox, h("p", { class: "err" }, e.message)));
    showKeys();

    const cur = h("input", { type: "password", autocomplete: "current-password" });
    const nw = h("input", { type: "password", autocomplete: "new-password", minlength: "10" });
    const msg = h("div", { class: "err", role: "alert" });
    if (me.has_password) parts.push(h("h3", {}, "Change password"),
      h("div", { class: "grid2" }, h("label", {}, "Current password", cur), h("label", {}, "New password (10+ characters)", nw)),
      msg,
      h("div", { class: "row" },
        h("button", { class: "btn small", onclick: async () => {
          msg.textContent = "";
          try { await api("PUT", "/api/me/password", { current: cur.value, new: nw.value }); toast("Password changed"); closeDialog(); } catch (e) { msg.textContent = e.message; }
        } }, "Change password")));
    parts.push(
      h("h3", {}, "Session"),
      h("div", { class: "row" },
        h("button", { class: "btn ghost small", onclick: async () => { await api("POST", "/api/logout", {}); location.href = "/login"; } }, "Sign out"),
        h("span", { class: "muted note" }, "V-max " + me.version)));
    dialog("Settings", ...parts);
  }

  // ── sidebar ──
  async function loadMe() {
    me = await api("GET", "/api/me");
    $("who").textContent = me.user.name || me.user.username;
    $("adminLink").hidden = !me.admin;
    const b = me.budget || {};
    const box = $("budget");
    if (b.key_mode !== "own" && b.limit_usd != null) {
      box.hidden = false;
      const pct = b.limit_usd > 0 ? Math.min(100, (100 * b.spent_usd) / b.limit_usd) : 100;
      $("budgetText").textContent = "$" + b.spent_usd.toFixed(2) + " of $" + b.limit_usd.toFixed(2) + " this month";
      $("meterBar").style.width = pct + "%";
      $("meter").classList.toggle("full", pct >= 100);
    } else box.hidden = true;
  }
  async function loadProjects() {
    const r = await api("GET", "/api/v1/projects?limit=100");
    const sel = $("project");
    const names = r.data.filter((p) => p.access === "owner").map((p) => p.name);
    if (project && !names.includes(project)) names.unshift(project);
    put(sel, h("option", { value: "" }, "Workspace (all projects)"), names.map((n) => h("option", { value: n }, n)));
    sel.value = project;
  }
  async function loadConvs() {
    const r = await api("GET", "/api/v1/sessions?limit=100");
    conversations = r.data;
    for (const c of conversations) if (c.live) live.add(c.id);
    renderConvs();
  }
  function renderConvs() {
    const box = $("convs");
    const mine = conversations.filter((c) => c.project === project);
    const others = conversations.filter((c) => c.project !== project).slice(0, 30);
    const item = (c) => h("div", { class: "conv" + (c.id === sessionId ? " on" : ""), tabindex: "0", role: "button",
      onclick: () => open(c.id).catch((e) => toast(e.message)),
      onkeydown: (e) => { if (e.key === "Enter") open(c.id).catch((x) => toast(x.message)); } },
      live.has(c.id) ? h("span", { class: "live", title: "running on the server" }) : null,
      h("span", { class: "t", title: c.title || "New conversation" }, c.title || "New conversation"),
      h("span", { class: "muted note-inline" }, ago(c.updated)),
      h("span", { class: "acts" },
        h("button", { class: "icon", title: "Rename", "aria-label": "Rename", onclick: (e) => { e.stopPropagation(); rename(c); } }, "✎"),
        h("button", { class: "icon", title: "Remove from list", "aria-label": "Remove from list", onclick: async (e) => {
          e.stopPropagation();
          await api("DELETE", "/api/v1/sessions/" + encodeURIComponent(c.id));
          await loadConvs();
        } }, "✕")));
    put(box,
      h("h3", {}, project ? project : "Workspace"),
      mine.length ? mine.map(item) : h("p", { class: "muted note" }, "No conversations here yet."),
      others.length ? h("h3", {}, "Other projects") : null,
      others.map((c) => { const e = item(c); e.title = "in " + (c.project || "workspace"); return e; }));
  }
  function rename(c) {
    const input = h("input", { value: c.title || "", maxlength: "120", "aria-label": "Title" });
    const go = async () => { await api("PATCH", "/api/v1/sessions/" + encodeURIComponent(c.id), { title: input.value }); closeDialog(); await loadConvs(); };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    dialog("Rename conversation", input, h("div", { class: "row note" }, h("button", { class: "btn", onclick: go }, "Save")));
  }
  function setProject(p, restart) {
    project = p;
    try { localStorage.setItem("vmax.project", p); } catch (e) { /* storage blocked */ }
    $("project").value = p;
    renderConvs();
    if (restart) newChat().catch((e) => toast(e.message));
  }
  function openSide() { $("side").classList.add("open"); }
  function closeSide() { $("side").classList.remove("open"); }

  $("project").addEventListener("change", (e) => setProject(e.target.value, true));
  $("newChat").addEventListener("click", () => newChat().catch((e) => toast(e.message)));
  $("settings").addEventListener("click", () => me && settings());
  $("menu").addEventListener("click", () => $("side").classList.toggle("open"));
  $("newProject").addEventListener("click", () => {
    const input = h("input", { placeholder: "my-project", maxlength: "64", "aria-label": "Folder name" });
    const msg = h("div", { class: "err", role: "alert" });
    const go = async () => {
      try {
        const r = await api("POST", "/api/v1/projects", { name: input.value.trim() });
        closeDialog();
        await loadProjects();
        setProject(r.name, true);
      } catch (e) { msg.textContent = e.message; }
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    dialog("New project folder", h("p", { class: "muted note" }, "A folder in your workspace. To start from a repository, create the folder and ask V-max to clone it."), input, msg,
      h("div", { class: "row" }, h("button", { class: "btn", onclick: go }, "Create")));
  });

  // ── start ──
  async function boot() {
    try {
      await loadMe();
      await Promise.all([loadProjects(), loadConvs()]);
    } catch (e) {
      banner("Could not load your account: " + e.message, true);
      return;
    }
    connect();
    try { await opened; } catch (e) { banner("Could not connect to the server; retrying…", true); return; }
    const m = location.hash.match(/c=([A-Za-z0-9_-]+)/);
    if (m) await open(m[1]).catch((e) => { toast(e.message); return newChat(); });
    else await newChat().catch(() => {});
  }
})();

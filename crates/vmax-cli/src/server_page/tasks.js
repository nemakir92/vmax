// V-max Server task board: background tasks through API v1 with the browser's sign-in. Text from
// the server is always inserted as text, never as HTML.
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);

  async function api(method, path, body) {
    const r = await fetch(path, {
      method,
      headers: body !== undefined ? { "content-type": "application/json", "x-vmax": "1" } : { "x-vmax": "1" },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: "same-origin",
    });
    if (r.status === 401) { location.href = "/login?next=/tasks"; throw new Error("signed out"); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error((d.error && d.error.message) || "HTTP " + r.status);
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
  function put(el, ...kids) {
    el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
    return el;
  }
  function ago(t) {
    if (!t) return "";
    const s = Date.now() / 1000 - t;
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return Math.floor(s / 86400) + " d ago";
  }
  function toast(text) {
    const t = h("div", { class: "toast", role: "status" }, text);
    document.body.append(t);
    setTimeout(() => t.remove(), 3500);
  }
  const money = (x) => "$" + (x || 0).toFixed(x >= 1 ? 2 : 3);

  const COLUMNS = [
    { key: "needs_input", title: "Waiting for you", match: (t) => t.status === "needs_input" },
    { key: "running", title: "Running", match: (t) => t.status === "running" },
    { key: "queued", title: "Queued", match: (t) => t.status === "queued" },
    { key: "done", title: "Done", match: (t) => t.status === "done" },
    { key: "other", title: "Stopped or failed", match: (t) => t.status === "failed" || t.status === "stopped" },
  ];
  const MODE = { "accept-edits": "Edits files without asking", default: "Asks before every change", plan: "Plans first", bypass: "Asks nothing" };
  const LABEL = { queued: "Queued", running: "Running", needs_input: "Waiting for you", done: "Done", failed: "Failed", stopped: "Stopped" };

  let tasks = [];
  let open = null; // the task shown in the dialog
  let follow = null; // its EventSource

  function changesText(c) {
    if (!c) return "";
    const n = (c.files || []).length;
    if (!n && !c.commits) return "no changes";
    return `${n} file${n === 1 ? "" : "s"} · +${c.insertions || 0} −${c.deletions || 0}`;
  }

  function card(t) {
    return h("button", { class: "tcard s-" + t.status, onclick: () => show(t.id), "aria-label": t.title + ", " + LABEL[t.status] },
      h("div", { class: "ttitle" }, t.title),
      h("div", { class: "tmeta" }, t.project, " · ", t.user),
      h("div", { class: "tmeta" },
        t.status === "done" ? changesText(t.changes) : t.status === "needs_input" ? (t.pending.length + " question" + (t.pending.length === 1 ? "" : "s")) : (t.error ? t.error : ""),
      ),
      h("div", { class: "tmeta dim" }, ago(t.finished || t.started || t.created), t.cost_usd ? " · " + money(t.cost_usd) : ""),
    );
  }

  function render() {
    const board = $("board");
    if (!tasks.length) {
      put(board, h("div", { class: "tempty" },
        h("h2", {}, "No tasks yet"),
        h("p", { class: "muted" }, "A task is an agent working on its own, in its own copy of a project, on a new branch. Start one and come back when it's done — or when it needs you."),
      ));
      return;
    }
    put(board, COLUMNS.map((c) => {
      const items = tasks.filter(c.match);
      return h("section", { class: "tcol", "aria-label": c.title },
        h("h2", {}, c.title, h("span", { class: "count" }, String(items.length))),
        items.map(card),
      );
    }));
  }

  async function refresh() {
    try {
      const all = [];
      let cursor = "";
      for (let i = 0; i < 5; i++) {
        const d = await api("GET", "/api/v1/tasks?limit=100" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : ""));
        all.push(...d.data);
        if (!d.next_cursor) break;
        cursor = d.next_cursor;
      }
      tasks = all;
      render();
      document.title = (tasks.filter((t) => t.status === "needs_input").length ? "(!) " : "") + "Tasks · V-max";
    } catch (e) {
      if (e.message !== "signed out") toast(e.message);
    }
  }

  // ── new task ──
  async function openForm() {
    $("form").hidden = false;
    $("fErr").textContent = "";
    try {
      const d = await api("GET", "/api/v1/projects?limit=100");
      const own = d.data.filter((p) => p.access === "owner");
      put($("fProject"), own.map((p) => h("option", { value: p.id }, p.name)));
      if (!own.length) $("fErr").textContent = "Make a project in the chat first (the + next to the project list).";
    } catch (e) { $("fErr").textContent = e.message; }
    $("fPrompt").focus();
  }
  $("newTask").addEventListener("click", openForm);
  $("fCancel").addEventListener("click", () => { $("form").hidden = true; });
  $("fStart").addEventListener("click", async () => {
    const prompt = $("fPrompt").value.trim();
    if (!prompt) { $("fErr").textContent = "Say what the agent should do."; return; }
    $("fStart").disabled = true;
    try {
      const t = await api("POST", `/api/v1/projects/${encodeURIComponent($("fProject").value)}/tasks`,
        { prompt, permission_mode: $("fMode").value });
      $("fPrompt").value = "";
      $("form").hidden = true;
      await refresh();
      show(t.id);
    } catch (e) { $("fErr").textContent = e.message; }
    $("fStart").disabled = false;
  });

  // ── one task ──
  function logEntry(e) {
    switch (e.type) {
      case "user": return h("div", { class: "lg user" }, h("b", {}, "You "), e.text.split("\n---\n")[0]);
      case "assistant": return h("div", { class: "lg say" }, e.text);
      case "tool": return h("div", { class: "lg tool" }, "▸ ", h("b", {}, e.name), " ", h("span", { class: "dim" }, e.input));
      case "tool_result": return h("div", { class: "lg out" + (e.error ? " bad" : "") }, e.output || "(no output)");
      case "request": return h("div", { class: "lg ask" }, "? Needs an answer: ", e.summary || e.kind);
      case "answered": return h("div", { class: "lg dim" }, "✓ answered");
      case "denied": return h("div", { class: "lg bad" }, "✗ ", e.tool, ": ", e.reason || "denied");
      case "notice": case "output": return h("div", { class: "lg dim" }, e.text);
      case "status": return h("div", { class: "lg end" }, "— ", LABEL[e.status] || e.status, e.error ? ": " + e.error : "");
      default: return null;
    }
  }

  function answerButtons(t, p) {
    const send = async (body) => {
      try {
        await api("POST", `/api/v1/tasks/${t.id}/approvals/${encodeURIComponent(p.requestId)}`, body);
        toast("Answered");
      } catch (e) { toast(e.message); }
    };
    if (p.kind === "approval") {
      return h("div", { class: "row" },
        h("button", { class: "btn small", onclick: () => send({ decision: "once" }) }, "Allow"),
        h("button", { class: "btn ghost small", onclick: () => send({ decision: "always" }) }, "Always allow"),
        h("button", { class: "btn ghost small", onclick: () => send({ decision: "deny" }) }, "Deny"));
    }
    if (p.kind === "plan") {
      return h("div", { class: "row" },
        h("button", { class: "btn small", onclick: () => send({ mode: "accept-edits" }) }, "Approve and edit"),
        h("button", { class: "btn ghost small", onclick: () => send({ mode: "default" }) }, "Approve, ask per change"),
        h("button", { class: "btn ghost small", onclick: () => send({ mode: null }) }, "Keep planning"));
    }
    return h("div", { class: "row" },
      h("button", { class: "btn small", onclick: () => send({ yes: true }) }, "Yes"),
      h("button", { class: "btn ghost small", onclick: () => send({ yes: false }) }, "No"));
  }

  function detail(t, log) {
    const d = $("dialog");
    const active = ["queued", "running", "needs_input"].includes(t.status);
    const short = (s) => (s ? s.slice(0, 8) : "…");
    const meta = h("dl", { class: "tdl" },
      h("dt", {}, "Project"), h("dd", {}, t.project, " · ", t.user),
      h("dt", {}, "Branch"), h("dd", {}, h("code", {}, t.branch), t.base ? ` (from ${short(t.base)}${t.head && t.head !== t.base ? " to " + short(t.head) : ""})` : ""),
      h("dt", {}, "Mode"), h("dd", {}, MODE[t.permission_mode] || t.permission_mode, t.model ? " · " + t.model : ""),
      h("dt", {}, "Started"), h("dd", {}, t.started ? ago(t.started) : "not yet", t.cost_usd ? " · " + money(t.cost_usd) : ""),
    );
    const pending = t.pending.length && t.can_manage
      ? h("section", { class: "tpending" }, h("h3", {}, "It needs you"),
        t.pending.map((p) => h("div", { class: "treq" },
          h("div", {}, h("b", {}, p.tool || p.kind), " ", p.summary || p.question || "Approve the plan?"),
          p.preview ? h("pre", { class: "diff" }, p.preview) : null,
          p.plan ? h("pre", { class: "plan" }, p.plan) : null,
          answerButtons(t, p))))
      : t.pending.length ? h("p", { class: "warn" }, "Waiting for ", t.user, " to answer.") : null;
    const changes = t.changes && (t.changes.files || []).length
      ? h("section", {}, h("h3", {}, "Changes ", h("span", { class: "muted" }, `${t.changes.commits} commit${t.changes.commits === 1 ? "" : "s"} · ${changesText(t.changes)}`)),
        h("ul", { class: "tfiles" }, t.changes.files.map((f) => h("li", {}, h("code", {}, f.path), " ",
          f.binary ? h("span", { class: "muted" }, "binary") : [h("span", { class: "ok" }, "+" + f.added), " ", h("span", { class: "bad" }, "−" + f.removed)]))),
        h("button", { class: "btn ghost small", onclick: async (ev) => {
          ev.target.disabled = true;
          try {
            const r = await api("GET", `/api/v1/tasks/${t.id}/diff`);
            ev.target.replaceWith(h("pre", { class: "diff" }, r.diff || "(empty)", r.truncated ? "\n… (cut short)" : ""));
          } catch (e) { toast(e.message); ev.target.disabled = false; }
        } }, "Show the diff"),
        h("p", { class: "muted small" }, "Merge it from a chat (\"merge ", t.branch, "\"), or push the branch and open a pull request."))
      : null;
    const actions = t.can_manage ? h("section", { class: "tactions" },
      !active ? h("div", { class: "follow" },
        h("label", { class: "sr", for: "fu" }, "Follow up"),
        h("textarea", { id: "fu", rows: "2", placeholder: "Follow up: ask for changes, or the next step. It continues in the same copy and conversation." }),
        h("button", { class: "btn small", onclick: async () => {
          const text = $("fu").value.trim();
          if (!text) return;
          try { await api("POST", `/api/v1/tasks/${t.id}/messages`, { text }); toast("Queued"); await reload(); } catch (e) { toast(e.message); }
        } }, "Send")) : null,
      h("div", { class: "row" },
        active ? h("button", { class: "btn ghost small", onclick: async () => {
          try { await api("POST", `/api/v1/tasks/${t.id}/cancel`); toast("Stopping…"); } catch (e) { toast(e.message); }
        } }, "Stop") : null,
        !active ? h("button", { class: "btn ghost small", onclick: () => remove(t, false) }, "Remove") : null,
        !active && t.base ? h("button", { class: "btn danger small", onclick: () => remove(t, true) }, "Remove with its branch") : null,
      )) : null;
    put(d,
      h("div", { class: "dhead" },
        h("h2", { id: "dTitle" }, t.title),
        h("span", { class: "chip s-" + t.status }, LABEL[t.status]),
        h("span", { class: "grow" }),
        h("button", { class: "icon", "aria-label": "Close", onclick: close }, "✕")),
      meta,
      t.error ? h("p", { class: "bad" }, t.error) : null,
      pending,
      t.result ? h("section", {}, h("h3", {}, "Its summary"), h("div", { class: "tresult" }, t.result)) : null,
      changes,
      actions,
      h("section", {}, h("h3", {}, "What it did"), h("div", { class: "tlog", id: "tlog" }, log.map(logEntry))),
    );
  }

  async function reload() {
    if (!open) return;
    try {
      const [t, lg] = await Promise.all([api("GET", `/api/v1/tasks/${open}`), api("GET", `/api/v1/tasks/${open}/log`)]);
      detail(t, lg.data);
      const el = $("tlog");
      if (el) el.scrollTop = el.scrollHeight;
    } catch (e) { toast(e.message); close(); }
  }

  async function show(id) {
    open = id;
    $("modal").hidden = false;
    await reload();
    if (follow) follow.close();
    follow = new EventSource(`/api/v1/tasks/${id}/events`);
    follow.addEventListener("task/log", (ev) => {
      const el = $("tlog");
      const node = logEntry(JSON.parse(ev.data));
      if (el && node) { el.append(node); el.scrollTop = el.scrollHeight; }
    });
    for (const name of ["task/status", "task/end"]) {
      follow.addEventListener(name, () => { reload(); refresh(); });
    }
    follow.addEventListener("task/end", () => { follow.close(); follow = null; });
  }

  function close() {
    open = null;
    if (follow) { follow.close(); follow = null; }
    $("modal").hidden = true;
  }
  $("modal").addEventListener("click", (e) => { if (e.target === $("modal")) close(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && open) close(); });

  async function remove(t, branch) {
    if (branch && !confirm(`Delete the branch ${t.branch} too? Commits on it that aren't merged are lost.`)) return;
    try {
      await api("DELETE", `/api/v1/tasks/${t.id}` + (branch ? "?delete_branch=true" : ""));
      toast("Removed");
      close();
      refresh();
    } catch (e) { toast(e.message); }
  }

  refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, 4000);
  const want = new URLSearchParams(location.search).get("task");
  if (want) show(want);
})();

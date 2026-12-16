// V-max Server admin page. Values from the server are inserted as text, never as HTML.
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
      else if (k === "value") e.value = v;
      else e.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat()) if (k != null && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
    return e;
  }
  function put(el, ...kids) {
    el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
    return el;
  }
  const money = (v) => "$" + (v || 0).toFixed(2);
  const nf = new Intl.NumberFormat();
  function when(t) {
    if (!t) return "—";
    const s = Date.now() / 1000 - t;
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return new Date(t * 1000).toLocaleDateString();
  }
  function toast(text) {
    const t = h("div", { class: "toast", role: "status" }, text);
    document.body.append(t);
    setTimeout(() => t.remove(), 3000);
  }
  async function act(fn, ok) {
    try { await fn(); if (ok) toast(ok); await load(); } catch (e) { toast(e.message); }
  }
  function linkBox(link, note) {
    const copy = h("button", { class: "btn small", onclick: async () => {
      try { await navigator.clipboard.writeText(link); toast("Link copied"); } catch (e) { toast("Select the link and copy it"); }
    } }, "Copy");
    return h("div", { class: "panel" }, h("p", { class: "muted" }, note), h("div", { class: "row" }, h("span", { class: "link" }, link), copy));
  }

  let data = null;
  let tab = "people";
  let usageDays = 30;

  // ── tabs ──
  for (const b of $("tabs").querySelectorAll("button")) {
    b.addEventListener("click", () => {
      tab = b.dataset.tab;
      for (const x of $("tabs").querySelectorAll("button")) x.setAttribute("aria-selected", String(x === b));
      for (const s of document.querySelectorAll("[role=tabpanel]")) s.hidden = s.id !== "tab-" + tab;
      render();
    });
  }

  async function load() {
    data = await api("GET", "/api/admin/overview");
    render();
  }

  function render() {
    if (!data) return;
    const s = data.server;
    put($("org-name"), " · " + data.org.name);
    put($("server"), "V-max " + s.version + " · sandbox " + s.sandbox + (s.limits ? " · limits on" : " · limits off") +
      (s.idle_stop ? " · stops after " + s.idle_stop + " min idle " : " "),
      s.idle_stop ? h("button", { class: "btn ghost small", onclick: async () => {
        if (!confirm("Stop the server now? Everyone's sessions end, and the machine shuts down until you start it again.")) return;
        try { await api("POST", "/api/admin/stop-server"); put($("server"), "Stopping… you can close this page."); } catch (e) { toast(e.message); }
      } }, "Stop server") : null);
    const users = data.users;
    const month = users.reduce((a, u) => a + (u.month.cost_usd || 0), 0);
    const calls = users.reduce((a, u) => a + (u.month.calls || 0), 0);
    put($("tiles"), 
      tile("People", nf.format(users.filter((u) => u.active).length), users.length + " accounts"),
      tile("Active now", s.active_runners + " / " + s.max_runners, "sandboxes running"),
      tile("Spend this month", money(month), nf.format(calls) + " model calls"),
      tile("Org keys", data.providers.filter((p) => p.org_key || p.env_key).length + " set", "of " + data.providers.filter((p) => p.key_required).length + " providers that need one"));
    ({ people, teams, projects: projectsTab, keys, settings, usage, ops, log })[tab]();
  }
  function tile(label, value, sub) {
    return h("div", { class: "tile" }, h("div", { class: "l" }, label), h("div", { class: "v" }, value), h("div", { class: "l" }, sub));
  }

  // ── people ──
  let lastLink = null;
  function people() {
    const box = $("tab-people");
    const sso = data.server.sso;
    const uname = h("input", { placeholder: sso ? "name@" + sso.allowed_domains[0] : "username", "aria-label": "Username", autocomplete: "off" });
    const role = h("select", { "aria-label": "Role" }, h("option", { value: "member" }, "Member"), h("option", { value: "admin" }, "Admin"), h("option", { value: "viewer" }, "Viewer"));
    const invite = h("div", { class: "panel" }, h("h2", {}, sso ? "Add someone" : "Invite someone"),
      sso ? h("p", { class: "muted note" }, sso.auto_create
        ? "Anyone with a company account (" + sso.allowed_domains.join(", ") + ") can sign in; adding them here is only needed to make someone an admin ahead of time."
        : "People sign in with their company account once you add them here.") : null,
      h("div", { class: "row" }, uname, role, h("button", { class: "btn", onclick: () => act(async () => {
        const r = await api("POST", "/api/v1/invites", { username: uname.value.trim(), role: role.value });
        if (r.link) lastLink = { link: r.link, note: "Send this sign-up link to " + uname.value.trim() + ". It works once and expires in " + r.expires_hours + " hours." };
        else toast(r.note || "Added");
      }) }, sso ? "Add" : "Create sign-up link")));
    const rs = data.settings;
    const rows = data.users.map((u) => {
      const r = u.runner;
      const budget = h("input", { class: "budget", type: "number", min: "0", step: "1", value: u.budget_usd == null ? "" : String(u.budget_usd),
        placeholder: rs.default_budget_usd == null ? "no limit" : "default " + rs.default_budget_usd, "aria-label": "Monthly budget for " + u.username,
        disabled: u.key_mode === "own" });
      budget.addEventListener("change", () => act(() => api("PATCH", "/api/v1/members/" + u.id, { budget_usd: budget.value === "" ? null : Number(budget.value) }), "Budget saved"));
      const roleSel = h("select", { "aria-label": "Role of " + u.username, onchange: (e) => act(() => api("PATCH", "/api/v1/members/" + u.id, { role: e.target.value }), "Role changed") },
        h("option", { value: "member" }, "Member"), h("option", { value: "admin" }, "Admin"), h("option", { value: "viewer" }, "Viewer"));
      roleSel.value = u.role;
      // The owner's role is fixed (they can also delete the organisation, later).
      const roleCell = u.role === "owner" ? h("span", { class: "tag on", title: "The organisation's owner" }, "Owner") : roleSel;
      const keySel = h("select", { "aria-label": "Keys used by " + u.username, onchange: (e) => act(() => api("PATCH", "/api/v1/members/" + u.id, { key_mode: e.target.value }), "Saved") },
        h("option", { value: "org" }, "Organisation"), h("option", { value: "own" }, "Their own"));
      keySel.value = u.key_mode;
      const spent = u.key_mode === "own"
        ? h("span", {}, money(u.month.cost_usd), h("span", { class: "muted" }, " own keys"))
        : h("span", { class: u.limit_usd != null && u.month.org_cost_usd >= u.limit_usd ? "warn" : "" }, money(u.month.org_cost_usd),
            u.limit_usd != null ? h("span", { class: "muted" }, " / " + money(u.limit_usd)) : null);
      return h("tr", {},
        h("td", {}, h("div", {}, u.name || u.username), h("div", { class: "muted" }, u.username)),
        h("td", {}, roleCell),
        h("td", {}, u.active ? h("span", { class: "tag on" }, "active") : h("span", { class: "tag off" }, "disabled")),
        h("td", {}, keySel, u.key_mode === "own" ? h("div", { class: "muted note-inline" }, (u.own_keys || []).map((k) => k.provider + " " + k.hint).join(", ") || "no keys yet") : null),
        h("td", {}, budget),
        h("td", { class: "num" }, spent, h("div", { class: "muted note-inline" }, nf.format(u.month.calls) + " calls" + (u.month.errors ? ", " + u.month.errors + " failed" : ""))),
        h("td", {}, r ? h("span", {}, h("span", { class: "tag on" }, r.connections ? "open" : "idle"), " ", h("span", { class: "muted note-inline" }, "since " + when(r.started))) : h("span", { class: "muted" }, "—")),
        h("td", { class: "muted" }, when(u.last_login)),
        h("td", {}, h("div", { class: "row" },
          r ? h("button", { class: "btn ghost small", onclick: () => act(() => api("POST", "/api/admin/users/" + u.id + "/stop"), "Session stopped") }, "Stop session") : null,
          h("button", { class: "btn ghost small", onclick: () => act(async () => {
            const x = await api("POST", "/api/admin/users/" + u.id + "/reset");
            lastLink = { link: x.link, note: "Password link for " + u.username + ". It works once and expires in " + x.expires_hours + " hours." };
          }) }, "Password link"),
          h("button", { class: "btn ghost small", onclick: () => {
            if (u.active && !confirm("Disable " + u.username + "? They are signed out and their session stops.")) return;
            act(() => api("PATCH", "/api/v1/members/" + u.id, { active: !u.active }), u.active ? "Disabled" : "Enabled");
          } }, u.active ? "Disable" : "Enable"))));
    });
    const inv = data.invites.length ? h("div", { class: "panel" }, h("h2", {}, "Open links"),
      h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "For"), h("th", {}, "Kind"), h("th", {}, "Role"), h("th", {}, "Expires"), h("th", {}))),
        h("tbody", {}, data.invites.map((i) => h("tr", {}, h("td", {}, i.username), h("td", {}, i.kind === "reset" ? "new password" : "sign-up"), h("td", {}, i.role),
          h("td", { class: "muted" }, new Date(i.expires * 1000).toLocaleString()),
          h("td", {}, h("button", { class: "btn ghost small", onclick: () => act(() => api("DELETE", "/api/v1/invites/" + i.id), "Link revoked") }, "Revoke"))))))) : null;
    put(box, 
      lastLink ? linkBox(lastLink.link, lastLink.note) : null,
      invite,
      h("div", { class: "panel" }, h("h2", {}, "People"),
        h("table", {}, h("thead", {}, h("tr", {}, ["Person", "Role", "Status", "API keys", "Monthly budget", "This month", "Session", "Last sign-in", ""].map((t, i) => h("th", { class: i === 5 ? "num" : "" }, t)))),
          h("tbody", {}, rows)),
        h("p", { class: "muted note" }, "Budgets cap spend on the organisation's keys per calendar month (UTC). Leave empty to use the default (Settings). People on their own keys have no budget.")),
      inv);
  }

  // ── teams ──
  async function teams() {
    const box = $("tab-teams");
    let t;
    try { t = { teams: (await api("GET", "/api/v1/teams?limit=100")).data }; } catch (e) { put(box, h("p", { class: "err" }, e.message)); return; }
    if (tab !== "teams") return;
    const name = h("input", { placeholder: "Team name", maxlength: "60", "aria-label": "New team name" });
    const create = h("div", { class: "panel" }, h("h2", {}, "New team"),
      h("p", { class: "muted note" }, "Teams group people so a project can be shared with them. People share projects with teams they are in; admins with any team."),
      h("div", { class: "row" }, name, h("button", { class: "btn", onclick: () => act(() => api("POST", "/api/v1/teams", { name: name.value.trim() }), "Team created") }, "Create")));
    const people = data.users.filter((u) => u.active || false);
    const panels = t.teams.map((team) => {
      const boxes = people.map((u) => {
        const c = h("input", { type: "checkbox", value: String(u.id) });
        c.checked = team.members.includes(u.id);
        return h("label", { class: "check" }, c, u.name || u.username);
      });
      const rename = h("input", { value: team.name, maxlength: "60", "aria-label": "Name of the team " + team.name });
      const save = h("button", { class: "btn small", onclick: () => act(() => api("PATCH", "/api/v1/teams/" + team.id, {
        name: rename.value.trim(),
        members: boxes.map((l) => l.querySelector("input")).filter((c) => c.checked).map((c) => Number(c.value)),
      }), "Team saved") }, "Save");
      const del = h("button", { class: "btn ghost small", onclick: () => {
        if (!confirm("Delete the team " + team.name + "? Projects shared with it become private.")) return;
        act(() => api("DELETE", "/api/v1/teams/" + team.id), "Team deleted");
      } }, "Delete");
      return h("div", { class: "panel" }, h("div", { class: "row" }, rename, save, del),
        h("div", { class: "muted" }, team.members.length + " member" + (team.members.length === 1 ? "" : "s")), boxes);
    });
    put(box, create, panels.length ? panels : h("p", { class: "muted" }, "No teams yet."));
  }

  // ── projects ──
  async function projectsTab() {
    const box = $("tab-projects");
    let p, t;
    try {
      const [pp, tt] = await Promise.all([api("GET", "/api/v1/projects?all=true&limit=100"), api("GET", "/api/v1/teams?limit=100")]);
      p = { projects: pp.data };
      t = { teams: tt.data };
    }
    catch (e) { put(box, h("p", { class: "err" }, e.message)); return; }
    if (tab !== "projects") return;
    const rows = p.projects.map((pr) => {
      const share = h("select", { "aria-label": "Who can see " + pr.name },
        h("option", { value: "private" }, "Only " + pr.owner),
        t.teams.map((team) => h("option", { value: "team:" + team.id }, "Team: " + team.name)),
        h("option", { value: "org" }, "Everyone in " + data.org.name));
      share.value = pr.visibility === "team" && pr.team_id ? "team:" + pr.team_id : pr.visibility;
      share.addEventListener("change", () => {
        const v = share.value;
        const body = v.startsWith("team:") ? { visibility: "team", team_id: v.slice(5) } : { visibility: v };
        act(() => api("PATCH", "/api/v1/projects/" + pr.id, body), "Sharing changed");
      });
      const repo = h("input", { value: pr.repo_url, placeholder: "https://github.com/…", "aria-label": "Repository of " + pr.name });
      repo.addEventListener("change", () => act(() => api("PATCH", "/api/v1/projects/" + pr.id, { repo_url: repo.value.trim() }), "Repository saved"));
      return h("tr", {},
        h("td", {}, h("b", {}, pr.name)),
        h("td", {}, pr.owner),
        h("td", {}, share),
        h("td", {}, repo),
        h("td", { class: "muted" }, when(pr.created)),
        h("td", {}, h("button", { class: "btn ghost small", onclick: () => {
          if (!confirm("Remove the record of " + pr.name + "? The folder stays in " + pr.owner + "'s workspace.")) return;
          act(() => api("DELETE", "/api/v1/projects/" + pr.id), "Project removed");
        } }, "Remove")));
    });
    put(box, h("div", { class: "panel" }, h("h2", {}, "Projects"),
      h("p", { class: "muted" }, "Each folder in someone's workspace is a project. Shared projects show their conversations to the people they are shared with; only the owner works in the folder. Admins manage sharing here but read a project's conversations only when it is shared with them."),
      p.projects.length
        ? h("table", {}, h("thead", {}, h("tr", {}, ["Project", "Owner", "Shared with", "Repository", "Created", ""].map((x) => h("th", {}, x)))), h("tbody", {}, rows))
        : h("p", { class: "muted" }, "No projects yet.")));
  }

  // ── keys ──
  function keys() {
    const rows = data.providers.map((p) => {
      const input = h("input", { type: "password", autocomplete: "off", placeholder: p.org_key ? "replace " + p.org_key : "paste a key", "aria-label": p.name + " key" });
      let state;
      if (!p.key_required) state = h("span", { class: "muted" }, "no key needed");
      else if (p.org_key) state = h("span", { class: "tag on" }, "stored " + p.org_key);
      else if (p.env_key) state = h("span", { class: "tag on" }, "from $" + p.env_name);
      else state = h("span", { class: "tag off" }, "missing");
      return h("tr", {},
        h("td", {}, h("b", {}, p.name), h("div", { class: "muted note-inline" }, p.base_url || "")),
        h("td", {}, state),
        h("td", {}, p.key_required ? h("div", { class: "row" }, input,
          h("button", { class: "btn small", onclick: () => act(() => api("PUT", "/api/v1/provider-keys/" + encodeURIComponent(p.name), { key: input.value }), "Key saved") }, "Save"),
          p.org_key ? h("button", { class: "btn ghost small", onclick: () => { if (confirm("Remove the " + p.name + " key?")) act(() => api("DELETE", "/api/v1/provider-keys/" + encodeURIComponent(p.name)), "Key removed"); } }, "Remove") : null) : null));
    });
    const apiBox = h("div", { class: "panel" }, h("h2", {}, "API keys for programs"), h("p", { class: "muted" }, "Loading…"));
    put($("tab-keys"), h("div", { class: "panel" }, h("h2", {}, "Model provider keys"),
      h("p", { class: "muted" }, "Used for everyone whose account is set to the organisation's keys. Keys are encrypted on the server and never enter a sandbox: sessions reach models only through the server's gateway, which adds the key."),
      h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Provider"), h("th", {}, "Key"), h("th", {}, "Set or replace"))), h("tbody", {}, rows))), apiBox);
    api("GET", "/api/v1/api-keys?all=true").then((r) => {
      put(apiBox, h("h2", {}, "API keys for programs"),
        h("p", { class: "muted" }, "Keys people made for API v1 (Settings → API keys in the app). Each acts as its owner within its scopes. Disabling someone revokes their keys."),
        r.data.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Owner", "Name", "Key", "Scopes", "Expires", "Last used", ""].map((x) => h("th", {}, x)))),
          h("tbody", {}, r.data.map((k) => h("tr", {}, h("td", {}, k.user), h("td", {}, k.name), h("td", {}, h("code", {}, k.prefix + "…")), h("td", {}, k.scopes.join(", ")),
            h("td", { class: "muted" }, k.expires ? new Date(k.expires * 1000).toLocaleDateString() : "never"), h("td", { class: "muted" }, when(k.last_used)),
            h("td", {}, h("button", { class: "btn ghost small", onclick: () => {
              if (confirm("Revoke " + k.user + "'s key " + k.name + "?")) act(() => api("DELETE", "/api/v1/api-keys/" + k.id), "Key revoked");
            } }, "Revoke")))))) : h("p", { class: "muted" }, "No API keys yet."));
    }).catch((e) => put(apiBox, h("p", { class: "err" }, e.message)));
  }

  // ── settings ──
  function settings() {
    const s = data.settings;
    const orgName = h("input", { value: data.org.name, maxlength: "80", "aria-label": "Organisation name" });
    const model = h("input", { value: s.default_model, "aria-label": "Default model" });
    const km = h("select", { "aria-label": "Default keys for new accounts" }, h("option", { value: "org" }, "Organisation keys"), h("option", { value: "own" }, "Their own keys"));
    km.value = s.default_key_mode;
    const budget = h("input", { type: "number", min: "0", step: "1", value: s.default_budget_usd == null ? "" : String(s.default_budget_usd), placeholder: "no limit", "aria-label": "Default monthly budget" });
    const modes = ["default", "accept-edits", "plan", "bypass"].map((m) => {
      const c = h("input", { type: "checkbox", value: m });
      c.checked = s.allowed_modes.includes(m);
      return h("label", { class: "check" }, c, m + (m === "bypass" ? " (no approvals; needs the policy to allow it)" : ""));
    });
    const models = h("textarea", { rows: "4", "aria-label": "Allowed models", placeholder: "anthropic/claude-sonnet\nopenai/gpt-5" });
    models.value = s.allowed_models.join("\n");
    const emode = h("select", { "aria-label": "Internet access" }, h("option", { value: "allowlist" }, "Only the sites below (recommended)"), h("option", { value: "open" }, "Any public website"));
    emode.value = s.egress_mode;
    const eallow = h("textarea", { rows: "8", class: "code", "aria-label": "Allowed sites", spellcheck: "false" });
    eallow.value = s.egress_allow.join("\n");
    const eg = data.server.egress;
    const policy = h("textarea", { class: "code", "aria-label": "Policy JSON", spellcheck: "false" });
    policy.value = JSON.stringify(s.policy, null, 2);
    const msg = h("div", { class: "err", role: "alert" });
    const save = h("button", { class: "btn", onclick: async () => {
      msg.textContent = "";
      let pol;
      try { pol = JSON.parse(policy.value); } catch (e) { msg.textContent = "Policy: " + e.message; return; }
      await act(() => api("PUT", "/api/v1/policy", {
        org_name: orgName.value.trim(),
        default_model: model.value.trim(),
        default_key_mode: km.value,
        default_budget_usd: budget.value === "" ? null : Number(budget.value),
        allowed_modes: modes.map((l) => l.querySelector("input")).filter((c) => c.checked).map((c) => c.value),
        allowed_models: models.value.split("\n").map((x) => x.trim()).filter(Boolean),
        egress_mode: emode.value,
        egress_allow: eallow.value.split("\n").map((x) => x.trim()).filter(Boolean),
        policy: pol,
      }), "Settings saved (policy changes apply to sessions that start from now)");
    } }, "Save settings");
    put($("tab-settings"), 
      h("div", { class: "panel grid2" }, h("h2", {}, "Organisation"),
        h("label", {}, "Name, shown to everyone in it", orgName),
        (data.limits && (data.limits.sandboxes != null || data.limits.budget_usd != null || data.limits.tasks != null))
          ? h("p", { class: "muted note" }, "Limits set by the server's operator: " +
              (data.limits.sandboxes != null ? data.limits.sandboxes + " sessions running at once" : "no session limit") + ", " +
              (data.limits.tasks != null ? data.limits.tasks + " background tasks at once" : "no task limit") + ", " +
              (data.limits.budget_usd != null ? "$" + data.limits.budget_usd.toFixed(2) + " a month on the organisation's keys" : "no monthly limit") + ".")
          : null),
      h("div", { class: "panel grid2" }, h("h2", {}, "Defaults"),
        h("label", {}, "Default model (provider/model)", model),
        h("label", {}, "API keys for new accounts", km),
        h("label", {}, "Monthly budget per person on organisation keys (USD, empty = no limit)", budget)),
      h("div", { class: "panel grid2" }, h("h2", {}, "What people may do"),
        h("div", {}, h("div", { class: "muted" }, "Permission modes"), modes),
        h("label", {}, "Allowed models: one prefix per line (empty = any)", models)),
      h("div", { class: "panel grid2" }, h("h2", {}, "Internet access from sessions"),
        h("p", { class: "muted note" }, !eg.on ? "The allowlist proxy is off on this server (egress_port in server.json)."
          : eg.enforced ? "Enforced: sessions can only reach the internet through this list."
          : "Not enforced by the firewall on this machine: sessions use the list, but a program could go around it (see the deployment guide)."),
        h("label", {}, "Sessions may reach", emode),
        h("label", {}, "Allowed sites, one per line (example.com, or *.example.com for its subdomains). Model calls and Git through the server are always allowed.", eallow)),
      h("div", { class: "panel" }, h("h2", {}, "Policy for every session"),
        h("p", { class: "muted" }, "Managed settings applied inside each sandbox and read-only there (deny rules, disabled features, audit). See the admin guide."),
        policy),
      msg, save,
      h("div", { class: "panel note" }, h("h2", {}, "Server"),
        h("p", { class: "muted" }, "Address " + data.server.public_url + " · database " + data.server.database + " · sandbox " + data.server.sandbox +
          " · per-person limits " + (data.server.limits ? data.server.memory_mb + " MiB memory, " + data.server.max_processes + " processes" : "off (see docs/server.md)") +
          " · idle sessions stop after " + data.server.idle_minutes + " min. These are set in server.json.")));
  }

  // ── spend ──
  async function usage() {
    const box = $("tab-usage");
    const pick = h("div", { class: "row" }, [7, 30, 90].map((d) => h("button", { class: "btn small" + (d === usageDays ? "" : " ghost"), onclick: () => { usageDays = d; usage(); } }, d + " days")));
    put(box, pick, h("p", { class: "muted" }, "Loading…"));
    let u;
    try { u = await api("GET", "/api/admin/usage?days=" + usageDays); } catch (e) { put(box, pick, h("p", { class: "err" }, e.message)); return; }
    const byId = new Map(data.users.map((x) => [x.id, x]));
    // One bar per day of the range, empty days included, so the shape is comparable.
    const got = new Map(u.by_day.map((d) => [d.day, d]));
    const days = [];
    for (let i = usageDays - 1; i >= 0; i--) {
      const day = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
      days.push(got.get(day) || { day, calls: 0, cost_usd: 0 });
    }
    const max = Math.max(0.0001, ...days.map((d) => d.cost_usd));
    const bars = h("div", { class: "bars", role: "img", "aria-label": "Spend per day; the table below has the numbers" },
      days.map((d) => { const b = h("div", { title: d.day + ": " + money(d.cost_usd) + ", " + d.calls + " calls" }); b.style.height = (d.cost_usd > 0 ? Math.max(2, (100 * d.cost_usd) / max) : 0) + "%"; return b; }));
    const total = u.by_day.reduce((a, d) => a + d.cost_usd, 0);
    const rows = u.by_user.slice().sort((a, b) => b.cost_usd - a.cost_usd).map((r) => {
      const p = byId.get(r.user_id) || { username: "#" + r.user_id };
      return h("tr", {}, h("td", {}, p.name || p.username), h("td", { class: "num" }, money(r.cost_usd)), h("td", { class: "num" }, money(r.org_cost_usd)),
        h("td", { class: "num" }, nf.format(r.calls)), h("td", { class: "num" }, nf.format(r.tokens)), h("td", { class: "num" }, nf.format(r.errors)));
    });
    put(box, pick,
      h("div", { class: "panel" }, h("h2", {}, "Spend per day: " + money(total) + " in " + usageDays + " days"),
        u.by_day.length ? [bars, h("div", { class: "axis" }, h("span", {}, days[0].day), h("span", {}, "highest day " + money(max)), h("span", {}, days[days.length - 1].day))] : h("p", { class: "muted" }, "No model calls yet.")),
      h("div", { class: "panel" }, h("h2", {}, "By person"),
        h("table", {}, h("thead", {}, h("tr", {}, ["Person", "Total", "On org keys", "Calls", "Tokens", "Failed"].map((t, i) => h("th", { class: i ? "num" : "" }, t)))), h("tbody", {}, rows)),
        h("p", { class: "muted note" }, "Counted by the server's gateway from each provider's answer, so it can't be changed from inside a sandbox. Costs use V-max's price list; local models count as free.")));
  }

  // ── V-max Ops ──
  function ops() {
    const box = $("tab-ops");
    if (!box.firstChild) {
      put(box, h("p", { class: "muted" }, "Sessions, model speed and failures, tool errors and safety decisions from everyone's usage logs. ",
        h("a", { href: "/admin/ops/", target: "_blank", rel: "noopener" }, "Open in a new tab")),
        h("iframe", { class: "ops", src: "/admin/ops/", title: "V-max Ops" }));
    }
  }

  // ── activity ──
  async function log() {
    const r = { log: (await api("GET", "/api/v1/audit-log?limit=300")).data };
    put($("tab-log"), h("div", { class: "panel" }, h("h2", {}, "Admin activity"),
      h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "Who"), h("th", {}, "What"), h("th", {}, "Target"), h("th", {}, "Detail"))),
        h("tbody", {}, r.log.map((e) => h("tr", {}, h("td", { class: "muted" }, new Date(e.ts * 1000).toLocaleString()), h("td", {}, e.actor), h("td", {}, e.action), h("td", {}, e.target), h("td", { class: "muted" }, e.detail)))))));
  }

  load().catch((e) => { put($("tiles"), h("p", { class: "err" }, e.message)); });
  setInterval(() => { if (tab === "people" && document.visibilityState === "visible" && !document.activeElement.matches("input, select, textarea")) load().catch(() => {}); }, 15000);
})();

"use strict";
async function verifyAccess(
  data,
  csrf,
  publicFlow = false,
  valid = () => true,
) {
  const post = async (step, body) => {
    if (!valid() || navigator.onLine === false)
      throw Error("Operation cancelled while offline");
    const r = await fetch((publicFlow ? "/auth/" : "/api/") + step, {
      method: "POST",
      cache: "no-store",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(6000),
    });
    if (r.status === 401 && !publicFlow) location.replace("/");
    const j = await r.json();
    if (!r.ok) throw Error(j.error || "Request rejected");
    return j;
  };
  if (!window.PublicKeyCredential)
    throw Error("Passkeys unavailable on this device");
  const decode = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (x) =>
      x.charCodeAt(0),
    );
  const encode = (b) =>
    btoa(String.fromCharCode(...new Uint8Array(b)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  const { options } = await post("begin", data);
  options.challenge = decode(options.challenge);
  if (options.user) options.user.id = decode(options.user.id);
  for (const k of [
    ...(options.allowCredentials || []),
    ...(options.excludeCredentials || []),
  ])
    k.id = decode(k.id);
  if (!valid()) throw Error("Cancelled");
  let key;
  try {
    key = await navigator.credentials[
      data.op === "register" ? "create" : "get"
    ]({ publicKey: options });
  } catch (e) {
    throw Error("Passkey verification cancelled or unavailable");
  }
  const response = {};
  for (const field of [
    "clientDataJSON",
    "attestationObject",
    "authenticatorData",
    "signature",
    "userHandle",
  ]) {
    if (key.response[field]) response[field] = encode(key.response[field]);
  }
  return post("finish", {
    credential: {
      id: key.id,
      type: key.type,
      rawId: encode(key.rawId),
      response,
    },
  });
}

(() => {
  const get = (id) => document.getElementById(id);
  if (!get("notice")) return;
  let csrf,
    working = false;
  const notice = (text) => (get("notice").textContent = text);
  async function submit(data) {
    if (working) return;
    working = true;
    notice("Verify your passkey…");
    try {
      const result = await verifyAccess(data, csrf, !!get("signin"));
      if (result.code) {
        notice("Private registration code · valid for 10 minutes");
        const field = element(get("notice"), "input");
        field.readOnly = true;
        field.value = result.code;
        field.onclick = () => field.select();
        setTimeout(() => field.remove(), 600000);
        scrollTo(0, 0);
      } else if (data.op === "register") {
        get("code").value = "";
        notice("Passkey created. Sign in to continue.");
      } else location.replace(data.op === "login" ? "/" : "/account");
    } catch (e) {
      notice(e.message);
      scrollTo(0, 0);
    } finally {
      working = false;
    }
  }
  if (get("signin")) {
    csrf = document.querySelector("meta[name=csrf]").content;
    get("signin").onclick = () => submit({ op: "login" });
    get("register").onclick = () =>
      submit({ op: "register", code: get("code").value.trim() });
    return;
  }
  function element(parent, tag, text = "") {
    const el = document.createElement(tag);
    el.textContent = text;
    parent.append(el);
    return el;
  }
  function field(p, label, type, value) {
    const l = element(p, "label", label + " ");
    const input = element(l, "input");
    input.type = type;
    if (type === "checkbox") input.checked = value;
    else input.value = value ?? "";
    return input;
  }
  function button(p, title, fn) {
    element(p, "button", title).onclick = fn;
  }
  function editor(p, u) {
    const name = u ? null : field(p, "Name", "text", "");
    const role = element(element(p, "label", "Role"), "select");
    for (const r of ["guest", "resident", "admin"]) element(role, "option", r);
    role.value = u?.role || "guest";
    const expires = field(
      p,
      "Expires locally (required for guests)",
      "datetime-local",
      "",
    );
    if (u?.expires) {
      const d = new Date(u.expires * 1000);
      expires.value = new Date(+d - d.getTimezoneOffset() * 60000)
        .toISOString()
        .slice(0, 16);
    }
    const enabled = field(p, "Enabled", "checkbox", u ? !!u.enabled : true);
    const permissions = {};
    for (const op of ["open_full", "open_pedestrian", "close"])
      permissions[op] = field(
        p,
        op.replace("_", " "),
        "checkbox",
        u ? u.allowed.includes(op) : op === "open_pedestrian",
      );
    if (!u)
      role.onchange = () => {
        for (const op in permissions)
          permissions[op].checked =
            role.value !== "guest" || op === "open_pedestrian";
      };
    button(p, u ? "Save changes" : "Create account", () =>
      submit({
        op: u ? "edit" : "create",
        uid: u?.id,
        name: name?.value,
        enabled: enabled.checked,
        role: role.value,
        expires: expires.value ? Date.parse(expires.value) / 1000 : null,
        allowed: Object.keys(permissions).filter((k) => permissions[k].checked),
      }),
    );
  }
  async function load() {
    const r = await fetch("/api/account", { cache: "no-store" });
    if (r.status === 401) return location.replace("/");
    if (!r.ok) throw Error("Account data unavailable");
    const data = await r.json();
    csrf = data.csrf;
    const root = get("accounts"),
      admin = data.role === "admin";
    element(root, "p", data.name + " · " + data.role);
    if (admin) editor(element(root, "details"), null);
    if (admin)
      root.lastChild.prepend(
        Object.assign(document.createElement("summary"), {
          textContent: "Add user",
        }),
      );
    for (const u of data.users) {
      const p = element(root, "details");
      element(
        p,
        "summary",
        u.name + " · " + u.role + (u.enabled ? "" : " · disabled"),
      );
      if (admin) editor(p, u);
      if (u.enabled)
        button(p, "New registration code", () =>
          submit({ op: "issue", uid: u.id }),
        );
      for (const k of u.keys) {
        const row = element(
          p,
          "p",
          new Date(k.created * 1000).toLocaleString() +
            " · " +
            k.key.slice(0, 10) +
            " ",
        );
        button(row, "Revoke", () => {
          if (
            confirm(
              "Revoke this passkey and sign out this account on every device?",
            )
          )
            submit({ op: "revoke", uid: u.id, key: k.key });
        });
      }
    }
    if (!admin) return;
    const settings = element(root, "details");
    element(settings, "summary", "Session settings");
    const idle = field(settings, "Idle seconds", "number", data.policy.idle);
    const life = field(
      settings,
      "Maximum seconds",
      "number",
      data.policy.lifetime,
    );
    button(settings, "Save and sign everyone out", () =>
      submit({ op: "policy", idle: +idle.value, lifetime: +life.value }),
    );
    const logs = element(root, "details");
    element(logs, "summary", "Recent activity");
    const names = new Map(data.users.map((u) => [u.id, u.name]));
    for (const row of data.audit)
      element(
        logs,
        "p",
        [
          new Date(row.at * 1000).toLocaleString(),
          names.get(row.actor) || row.actor,
          row.event,
          row.result.replace(/[a-f0-9]{64}/g, (x) => names.get(x) || x),
        ].join(" · "),
      );
  }
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) location.reload();
  });
  window.addEventListener("pagehide", () => {
    notice("");
    get("accounts").replaceChildren();
  });
  load().catch((e) => notice(e.message));
})();

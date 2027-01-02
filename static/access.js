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
      signal: AbortSignal.timeout(
        ["issue", "resend", "testmail"].includes(data.op) ? 30000 : 6000,
      ),
    });
    if (r.status === 401 && !publicFlow) location.reload();
    const j = await r.json();
    if (!r.ok) throw Error(j.error || "Request rejected");
    return j;
  };
  if (data.op === "preview") return post("invitation", { code: data.code });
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
  const { options, ticket } = await post("begin", data);
  if (ticket) return post("finish", { ticket });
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
        showInvite(result);
      } else if (result.delivery) {
        notice("SMTP test · " + result.delivery);
      } else if (data.op === "register") {
        get("code").value = "";
        notice("Passkey created. Sign in to continue.");
      } else if (data.op === "login") {
        history.replaceState(null, "", "/");
        location.reload();
      } else if (["create", "edit", "delete"].includes(data.op))
        location.hash = "users";
      else {
        await load();
        if (data.op === "gate_settings") notice("Gate settings saved");
        if (data.op === "mail") notice("Email settings saved");
      }
    } catch (e) {
      notice(e.message);
      get("accountPanel")?.scrollTo(0, 0);
    } finally {
      working = false;
    }
  }
  if (location.pathname === "/register") {
    const token = location.hash.slice(10);
    const valid = /^#register=[A-Za-z0-9_-]{32}$/.test(location.hash);
    history.replaceState(null, "", "/register");
    if (!valid) {
      notice("Open the complete invitation link or request a new one.");
      return;
    }
    csrf = document.querySelector("meta[name=csrf]").content;
    const create = get("register");
    verifyAccess({ op: "preview", code: token }, csrf, true)
      .then((user) => {
        get("welcome").textContent = "Welcome, " + user.name;
        get("role").textContent =
          "Role · " +
          { guest: "Guest", resident: "Resident", admin: "Administrator" }[
            user.role
          ];
        notice(
          "Use Face ID, a fingerprint or your device PIN. This invitation works once within 10 minutes of issue.",
        );
        create.hidden = false;
        let registered;
        create.onclick = async () => {
          create.disabled = true;
          try {
            if (!registered) {
              const result = await verifyAccess(
                { op: "register", code: token },
                csrf,
                true,
              );
              registered = result.registered;
            }
            notice("Passkey created. Confirm your new passkey to continue.");
            await verifyAccess({ op: "login", registered }, csrf, true);
            location.replace("/");
          } catch (e) {
            if (registered) {
              create.textContent = "Continue with new passkey";
              notice("Passkey saved. Confirm it to finish signing in.");
            } else notice(e.message);
            create.disabled = false;
          }
        };
      })
      .catch((e) => notice(e.message));
    return;
  }
  if (location.hash.startsWith("#register=")) {
    location.replace("/register" + location.hash);
    return;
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
  let cleanup = () => {};
  function showInvite(result) {
    cleanup();
    const root = get("accounts");
    root.replaceChildren();
    notice(
      result.delivery
        ? "Email · " + result.delivery
        : "Private registration invitation",
    );
    const p = element(root, "section");
    element(
      p,
      "p",
      "Share only with the intended user. The link, QR and code work once, for 10 minutes from issue. Open while signed out on LAN or WireGuard.",
    );
    const link = field(p, "Registration link", "text", result.url);
    const code = field(p, "One-time code", "text", result.code);
    for (const f of [code, link]) {
      f.readOnly = true;
      f.onclick = () => f.select();
    }
    button(p, "Copy link", async () => {
      try {
        await navigator.clipboard.writeText(result.url);
        notice("Link copied");
      } catch {
        link.select();
        notice("Select Copy on your device");
      }
    });
    const file = new File(
      [Uint8Array.from(atob(result.qr), (c) => c.charCodeAt(0))],
      "gate-invitation.png",
      { type: "image/png" },
    );
    const url = URL.createObjectURL(file);
    function share(label, payload) {
      if (
        navigator.share &&
        (!navigator.canShare || navigator.canShare(payload))
      )
        button(p, label, () =>
          navigator.share(payload).catch((e) => {
            if (e.name !== "AbortError")
              notice("Use Copy link or Save QR instead");
          }),
        );
    }
    share("Share link", { url: result.url });
    const img = element(p, "img");
    img.src = url;
    img.alt = "Private registration QR";
    share("Share QR", { files: [file] });
    const save = element(p, "a", "Save QR");
    save.href = url;
    save.download = file.name;
    button(p, "Done", () => render());
    const timer = setTimeout(() => render(), 600000);
    cleanup = () => {
      clearTimeout(timer);
      URL.revokeObjectURL(url);
    };
    get("accountPanel")?.scrollTo(0, 0);
  }
  function editor(p, u, data) {
    element(p, "h2", "Account settings");
    const name = u ? null : field(p, "Name", "text", "");
    const enabled = field(
      p,
      "Account enabled",
      "checkbox",
      u ? !!u.enabled : true,
    );
    const roles = element(p, "fieldset");
    element(roles, "legend", "Role");
    const permissions = {};
    let role = u?.role || "guest";
    for (const [value, label] of Object.entries({
      admin: "Administrator",
      resident: "Resident",
      guest: "Guest",
    })) {
      const radio = field(roles, label, "radio", value);
      radio.name = "role";
      radio.checked = role === value;
      radio.onchange = () => {
        role = value;
        if (!u)
          for (const op in permissions)
            permissions[op].checked =
              role !== "guest" || op === "open_pedestrian";
      };
    }
    const expires = field(
      p,
      "Local expiry (required for guests)",
      "datetime-local",
      "",
    );
    if (u?.expires) {
      const d = new Date(u.expires * 1000);
      expires.value = new Date(+d - d.getTimezoneOffset() * 60000)
        .toISOString()
        .slice(0, 16);
    }
    element(p, "h2", "Gate permissions");
    for (const [op, label] of Object.entries({
      open_full: "Full gate opening",
      open_pedestrian: "Pedestrian opening",
      close: "Gate closing",
    }))
      permissions[op] = field(
        p,
        label,
        "checkbox",
        u ? u.allowed.includes(op) : op === "open_pedestrian",
      );
    const live = data.live_mode && field(p, "Allow physical gate commands", "checkbox", !!u?.live_gate);
    if (live) element(p, "p", "Only the selected gate operations will be enabled. Keep this off for observers.");
    element(p, "h2", "Front Door");
    const door = field(p, data.simulation ? "Allow front door unlock" : "Show front door status", "checkbox", !!u?.allow_door);
    if (data.simulation) element(p, "p", "Every unlock requires a fresh passkey verification.");
    element(p, "h2", "Security");
    const verify = field(
      p,
      "Require passkey for gate operations",
      "checkbox",
      !!u?.verify_gate,
    );
    element(
      p,
      "p",
      "Sign-in and sensitive account changes always require a passkey.",
    );
    button(p, u ? "Save changes" : "Create account", () =>
      submit({
        op: u ? "edit" : "create",
        uid: u?.id,
        name: name?.value,
        enabled: enabled.checked,
        role,
        verify_gate: verify.checked,
        ...(live ? {live_gate: live.checked} : {}),
        allow_door: door.checked,
        expires: expires.value ? Date.parse(expires.value) / 1000 : null,
        allowed: Object.keys(permissions).filter((k) => permissions[k].checked),
      }),
    );
  }
  function keys(p, u, admin, smtp) {
    element(p, "h2", "Registered passkeys");
    for (const k of u.keys) {
      const row = element(
        p,
        "p",
        new Date(k.created * 1000).toLocaleString() +
          " · " +
          k.key.slice(0, 10) +
          " ",
      );
      button(row, "Revoke passkey", () => {
        if (
          confirm(
            "Revoke this passkey and sign out this account on every device?",
          )
        )
          submit({ op: "revoke", uid: u.id, key: k.key });
      });
      row.lastChild.className = "danger";
    }
    if (!u.enabled) return;
    element(
      p,
      "p",
      "A new invitation replaces any previous unused code for this user.",
    );
    button(
      p,
      u.keys.length
        ? "Add another passkey"
        : "Generate registration link and QR",
      () => submit({ op: "issue", uid: u.id }),
    );
    if (admin && smtp.enabled) {
      const email = field(p, "Recipient email", "email", "");
      button(p, "Send registration invitation", () => {
        if (
          email.value &&
          email.reportValidity() &&
          confirm(
            "Send a registration link for " +
              u.name +
              " (" +
              u.role +
              ") to " +
              email.value +
              "?",
          )
        )
          submit({ op: "issue", uid: u.id, recipient: email.value });
      });
    }
  }
  let seq = 0;
  async function load() {
    const current = ++seq;
    cleanup();
    notice("");
    const root = get("accounts");
    root.replaceChildren();
    const r = await fetch("/api/account", { cache: "no-store" });
    if (r.status === 401) return location.reload();
    if (!r.ok) throw Error("Account data unavailable");
    const data = await r.json();
    if (current !== seq) return;
    csrf = data.csrf;
    const admin = data.role === "admin";
    const titles = {
      home: "Account access",
      users: "User management",
      add: "Add user",
      me: "My passkeys",
      pending: "Invitation management",
      policy: "Session settings",
      gate: "Gate settings",
      ...(data.simulation ? {door: "Front door simulation"} : {}),
      smtp: "Email / SMTP settings",
      logs: "Recent activity",
    };
    const id = location.hash.slice(1) || "home";
    const user = admin && data.users.find((u) => u.id === id);
    const page = user
      ? "edit"
      : Object.hasOwn(titles, id) && (admin || id === "me")
        ? id
        : "home";
    get("accountTitle").textContent = user ? user.name : titles[page];
    function nav(to, label) {
      const a = element(root, "a", label);
      a.href = "#" + to;
      a.className = label.startsWith("←") ? "nav back" : "nav";
    }
    if (page === "home") {
      element(root, "p", data.name + " · " + data.role);
      for (const k of [
        "users",
        "me",
        "pending",
        "gate",
        "door",
        "policy",
        "smtp",
        "logs",
      ])
        if (titles[k] && (admin || k === "me")) nav(k, titles[k]);
      return;
    }
    const sub = ["edit", "add"].includes(page);
    nav(sub ? "users" : "home", sub ? "← User management" : "← Account access");
    if (page === "users") {
      nav("add", "Add user");
      for (const u of data.users)
        nav(
          u.id,
          u.name +
            " · " +
            u.role +
            (!u.enabled
              ? " · disabled"
              : u.expires && u.expires * 1000 <= Date.now()
                ? " · expired"
                : ""),
        );
      return;
    }
    const p = element(root, "section");
    if (sub) editor(p, user, data);
    if (page === "edit" || page === "me")
      keys(
        p,
        user || data.users.find((u) => u.id === data.uid),
        admin,
        data.smtp,
      );
    const names = new Map(data.users.map((u) => [u.id, u.name]));
    if (admin)
      for (const [uid, name] of Object.entries(data.deleted))
        names.set(uid, name + " (deleted)");
    if (page === "edit" && user.id !== data.uid) {
      element(p, "h2", "Account removal");
      button(p, "Delete user", () => {
        if (
          confirm(
            "Permanently delete " +
              user.name +
              "? All sessions, invitations and passkeys will be removed. Audit history will remain.",
          )
        )
          submit({ op: "delete", uid: user.id, confirm: user.name });
      });
      p.lastChild.className = "danger";
    }
    if (page === "pending") {
      if (!data.pending.length) element(p, "p", "No pending invitations");
      for (const i of data.pending) {
        element(p, "h2", names.get(i.uid));
        element(
          p,
          "p",
          [
            i.recipient,
            i.status,
            "Expires " + new Date(i.expires * 1000).toLocaleString(),
          ]
            .filter(Boolean)
            .join(" · "),
        );
        button(p, i.recipient ? "Resend email" : "Regenerate link and QR", () =>
          submit({ op: "resend", uid: i.uid }),
        );
        button(p, "Revoke invitation", () => {
          if (confirm("Cancel this invitation?"))
            submit({ op: "cancel", uid: i.uid });
        });
        p.lastChild.className = "danger";
      }
    }
    if (page === "door") {
      const select = element(element(p, "label", "Simulated outcome"), "select");
      for (const value of ["success", "failure", "timeout", "unavailable"]) {
        const item = element(select, "option", value);
        item.selected = value === data.door_test;
      }
      button(p, "Reset simulator and save", () => submit({op:"door_test", outcome:select.value}));
    }
    if (page === "gate") {
      const name = field(p, "Gate name", "text", data.gate.name);
      name.required = true;
      name.maxLength = 60;
      const locationField = field(
        p,
        "Gate location",
        "text",
        data.gate.location,
      );
      locationField.maxLength = 160;
      element(
        p,
        "p",
        "The name and location appear before sign-in and in invitation emails. Leave the location blank to hide it.",
      );
      button(p, "Save gate settings", () => {
        if (name.reportValidity())
          submit({
            op: "gate_settings",
            name: name.value,
            location: locationField.value,
          });
      });
    }
    if (page === "smtp") {
      const m = data.smtp;
      const enabled = field(p, "Enable email", "checkbox", !!m.enabled);
      const host = field(p, "SMTP server", "text", m.host);
      const port = field(p, "SMTP port (465, 587 or custom)", "number", m.port);
      port.min = 1;
      port.max = 65535;
      const tls = element(element(p, "label", "Encryption"), "select");
      for (const [key, title] of [
        ["implicit", "SSL/TLS"],
        ["starttls", "STARTTLS"],
      ])
        element(tls, "option", title).value = key;
      tls.value = m.tls;
      port.oninput = () => {
        if (port.value === "465") tls.value = "implicit";
        if (port.value === "587") tls.value = "starttls";
      };
      const username = field(p, "SMTP username", "text", m.username);
      const password = field(p, "SMTP password", "password", "");
      password.autocomplete = "new-password";
      if (m.saved) password.placeholder = "Leave blank to keep saved password";
      element(
        p,
        "p",
        "Re-enter the password if changing server, port, encryption or username. Clear the username to remove stored credentials.",
      );
      const display = field(p, "Sender name", "text", m.display);
      const sender = field(p, "Sender email", "email", m.sender);
      button(p, "Save email settings", () => {
        if (!port.reportValidity() || !sender.reportValidity()) return;
        if (
          (+port.value === 587 && tls.value !== "starttls") ||
          (+port.value === 465 && tls.value !== "implicit")
        ) {
          notice("Choose STARTTLS for port 587 or SSL/TLS for port 465.");
          return;
        }
        const secret = password.value;
        password.value = "";
        submit({
          op: "mail",
          enabled: enabled.checked,
          host: host.value,
          port: +port.value,
          tls: tls.value,
          username: username.value,
          password: secret,
          display: display.value,
          sender: sender.value,
        });
      });
      element(
        p,
        "p",
        "Test email uses saved settings. Save and enable email first.",
      );
      const dirty = () => {
        test.disabled = true;
        notice("Save changes before sending a test email.");
      };
      for (const input of [
        host,
        port,
        tls,
        username,
        password,
        display,
        sender,
        enabled,
      ])
        input.addEventListener("input", dirty);
      const to = field(p, "Test recipient", "email", "");
      button(p, "Send test email", () =>
        submit({ op: "testmail", recipient: to.value }),
      );
      const test = p.lastChild;
      test.disabled = !m.enabled;
    }
    if (page === "policy") {
      const idle = field(p, "Idle seconds", "number", data.policy.idle),
        life = field(p, "Maximum seconds", "number", data.policy.lifetime);
      const grace = element(
        element(p, "label", "Administrator verification"),
        "select",
      );
      for (const seconds of [0, 60, 300, 600])
        element(
          grace,
          "option",
          seconds
            ? seconds / 60 + " minute" + (seconds === 60 ? "" : "s")
            : "Always verify",
        ).value = seconds;
      grace.value = data.policy.grace;
      element(
        p,
        "p",
        "After a verified admin action, routine changes can reuse verification in this session. Deletion, passkey revocation and session settings always require a passkey.",
      );
      button(p, "Save and sign everyone out", () =>
        submit({
          op: "policy",
          grace: +grace.value,
          idle: +idle.value,
          lifetime: +life.value,
        }),
      );
    }
    if (page === "logs")
      for (const row of data.audit)
        element(
          p,
          "p",
          [
            new Date(row.at * 1000).toLocaleString(),
            names.get(row.actor) || row.actor,
            row.event,
            row.result.replace(/[a-f0-9]{64}/g, (x) => names.get(x) || x),
          ].join(" · "),
        );
  }
  const panel = get("accountPanel");
  panel.addEventListener("cancel", (e) => {
    e.preventDefault();
    location.hash = panel.querySelector("a").hash;
  });
  if (location.pathname === "/account")
    history.replaceState(null, "", "/" + (location.hash || "#home"));
  function render() {
    const home = get("landing");
    if (home && ["", "#dashboard", "#controls"].includes(location.hash)) {
      const controls = location.hash === "#controls" && !!get("btnOpen");
      document.body.classList.toggle("show-gate", controls);
      const back = panel.querySelector("a");
      back.href = controls ? "#controls" : "#dashboard";
      back.textContent = controls ? "← Gate dashboard" : "← Home Access";
      document.title = controls ? get("gateName").textContent : "Home Access";
    }
    if (
      !location.hash ||
      location.hash === "#dashboard" || location.hash === "#controls" ||
      location.hash.startsWith("#register=")
    ) {
      seq++;
      cleanup();
      notice("");
      get("accounts").replaceChildren();
      if (panel.open) {
        panel.close();
        window.dispatchEvent(new Event("gate-return"));
      }
      return;
    }
    if (!panel.open) {
      panel.showModal();
      get("accountTitle").focus({ preventScroll: true });
    }
    panel.scrollTop = 0;
    load().catch((e) => notice(e.message));
  }
  window.addEventListener("hashchange", render);
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) render();
  });
  window.addEventListener("pagehide", () => {
    cleanup();
    notice("");
    get("accounts").replaceChildren();
  });
  render();
})();

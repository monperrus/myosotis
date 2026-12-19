// myosotis recovery page: decrypts kit files in memory with the Ledger-typed passphrase (scrypt files).
// Nothing is sent anywhere: the Content-Security-Policy allows no request but to this page's own origin,
// for the kit files.
"use strict";
(() => {
  const config = JSON.parse(document.getElementById("config").textContent);
  const $ = (id) => document.getElementById(id);
  const served = location.protocol === "https:" || location.protocol === "http:";
  const picked = new Map(); // file name -> File, when the page was opened from a disk
  let unlocked = null; // {route: "ledger", label, decrypter}

  const say = (id, text) => { $(id).textContent = text; };
  const tick = () => new Promise((r) => setTimeout(r, 0));

  function unpad(bytes) {
    let end = bytes.length;
    while (end > 0 && bytes[end - 1] === 0) end--;
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, end));
  }

  // Constant time in the length of the longer value: no early exit on the first difference.
  function same(a, b) {
    const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
    let diff = x.length ^ y.length;
    for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
    return diff === 0;
  }

  async function load(file) {
    if (served) {
      const r = await fetch("kit/" + encodeURIComponent(file), { cache: "no-store", credentials: "omit" });
      if (!r.ok) throw new Error(`kit/${file}: HTTP ${r.status}`);
      return new Uint8Array(await r.arrayBuffer());
    }
    const f = picked.get(file);
    if (!f) throw new Error(`${file} is not in the chosen folder`);
    return new Uint8Array(await f.arrayBuffer());
  }

  const has = (name, route) => (config.entries[name] || []).includes(route);

  async function read(name) {
    const route = unlocked.route;
    if (!has(name, route)) throw new Error(`${name} has no ${route} file`);
    return unpad(await unlocked.decrypter.decrypt(await load(`${name}.${route}.age`)));
  }

  function setUnlocked(state, routeName) {
    unlocked = state;
    say("route-name", routeName);
    $("work").hidden = false;
    $("unlock").hidden = true;
    const sel = $("entry");
    sel.replaceChildren();
    for (const name of Object.keys(config.entries).sort()) {
      if (name === config.hints || !has(name, state.route)) continue;
      sel.append(new Option(name, name));
    }
  }

  function lock() {
    unlocked = null;
    $("passphrase").value = "";
    $("slots").replaceChildren();
    $("result").hidden = true;
    hideSecret();
    $("work").hidden = true;
    $("unlock").hidden = false;
    say("unlock-status", "");
  }

  async function unlockLedger() {
    const pass = $("passphrase").value;
    if (!pass) return;
    const probe = Object.keys(config.entries).find((n) => has(n, "ledger"));
    if (!probe) return say("unlock-status", "This kit has no Ledger passphrase file.");
    say("unlock-status", "Checking the passphrase (a few seconds)…");
    await tick();
    const d = new age.Decrypter();
    d.addPassphrase(pass);
    $("passphrase").value = "";
    try {
      await d.decrypt(await load(`${probe}.ledger.age`));
    } catch (e) {
      return say("unlock-status", `Not unlocked: ${e.message}`);
    }
    setUnlocked({ route: "ledger", label: "the Ledger", decrypter: d }, "the Ledger");
  }

  async function testSlots() {
    const box = $("slots");
    box.replaceChildren();
    $("result").hidden = true;
    $("test-start").disabled = true;
    const slots = config.slots.filter((s) => has(s.kit, unlocked.route));
    const skipped = config.slots.filter((s) => !has(s.kit, unlocked.route)).map((s) => s.name);
    const status = document.createElement("p");
    status.className = "note";
    box.append(status);
    let hints = {};
    const values = new Map();
    try {
      if (has(config.hints, unlocked.route)) {
        status.textContent = "Reading the cues…";
        await tick();
        hints = JSON.parse((await read(config.hints)) || "{}");
      }
      for (const [i, s] of slots.entries()) {
        status.textContent = `Reading the kit: ${i + 1}/${slots.length}…`;
        await tick();
        values.set(s.name, await read(s.kit));
      }
    } catch (e) {
      status.textContent = `Stopped: ${e.message}`;
      $("test-start").disabled = false;
      return;
    }
    status.textContent = skipped.length ? `Not on this route: ${skipped.join(", ")}.` : "";
    const results = {};
    for (const s of slots) {
      const div = document.createElement("div");
      div.className = "slot";
      const title = document.createElement("strong");
      title.textContent = s.name;
      const uses = document.createElement("div");
      uses.className = "uses";
      uses.textContent = "Typed in: " + ([...s.uses, ...s.aliases.filter((a) => !s.uses.includes(a))].join(", ")
        || "uses not modelled");
      const cue = document.createElement("div");
      cue.className = "cue";
      const c = [s.name, ...s.aliases].map((k) => hints[k]).find((h) => h);
      cue.textContent = c ? `Cue: ${c}` : "(no cue in the kit's hints)";
      const input = document.createElement("input");
      input.type = "password";
      input.autocomplete = "off";
      input.setAttribute("aria-label", s.name);
      input.dataset.slot = s.name;
      const verdict = document.createElement("span");
      div.append(title, uses, cue, input, verdict);
      box.append(div);
      input.addEventListener("keydown", (ev) => {
        if (ev.key !== "Enter" || !values.has(s.name)) return;
        const ok = same(values.get(s.name), input.value);
        input.value = "";
        input.disabled = true;
        values.delete(s.name);
        results[s.name] = ok ? "match" : "mismatch";
        verdict.className = ok ? "match" : "mismatch";
        verdict.textContent = ok ? " match" : " MISMATCH";
        const next = box.querySelector("input:not(:disabled)");
        if (next) next.focus();
        else finish(results);
      });
    }
    const first = box.querySelector("input");
    if (first) first.focus();
    else $("test-start").disabled = false;
  }

  function finish(results) {
    const route = unlocked.route;
    const day = new Date().toISOString().slice(0, 10);
    const pairs = Object.entries(results).map(([k, v]) => `${k}=${v}`).join(" ");
    $("result-line").value = `myosotis-slots-result 1 ${day} ${route} ${pairs}`;
    $("result").hidden = false;
    $("test-start").disabled = false;
    const bad = Object.values(results).filter((v) => v !== "match").length;
    say("route-name", `${unlocked.label}: ${Object.keys(results).length - bad}/${Object.keys(results).length} match`);
  }

  let hideTimer = null;
  function hideSecret() {
    clearTimeout(hideTimer);
    $("secret").textContent = "";
    $("revealed").hidden = true;
  }

  async function reveal() {
    const name = $("entry").value;
    if (!name) return;
    try {
      $("secret").textContent = await read(name);
      $("revealed").hidden = false;
      clearTimeout(hideTimer);
      hideTimer = setTimeout(hideSecret, 60000);
    } catch (e) {
      $("secret").textContent = `error: ${e.message}`;
      $("revealed").hidden = false;
    }
  }

  // wiring
  if (config.ledgerEntry) say("ledger-entry", `entry "${config.ledgerEntry}"`);
  if (!served) {
    $("source").hidden = false;
    $("folder").addEventListener("change", (ev) => {
      picked.clear();
      for (const f of ev.target.files) picked.set(f.name, f);
      say("source-status", `${picked.size} files read.`);
    });
  }
  $("unlock-ledger").addEventListener("click", unlockLedger);
  $("passphrase").addEventListener("keydown", (ev) => { if (ev.key === "Enter") unlockLedger(); });
  $("lock").addEventListener("click", lock);
  $("test-start").addEventListener("click", testSlots);
  $("reveal").addEventListener("click", reveal);
  $("hide").addEventListener("click", hideSecret);
  addEventListener("pagehide", lock);
})();

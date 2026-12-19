// myosotis recovery page: decrypts kit files in memory, with the Ledger's OpenPGP app over WebHID (the card
// files: the X25519 exchange happens on the device, one "Decrypt?" per file) or with the passphrase the
// Ledger types (the scrypt files). Nothing is sent anywhere: the Content-Security-Policy allows no request
// but to this page's own origin, for the kit files.
"use strict";
(() => {
  const config = JSON.parse(document.getElementById("config").textContent);
  const $ = (id) => document.getElementById(id);
  const served = location.protocol === "https:" || location.protocol === "http:";
  const picked = new Map(); // file name -> File, when the page was opened from a disk
  let unlocked = null; // {route: "card" | "ledger", label, decrypter, card?}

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
    if (unlocked && unlocked.card) unlocked.card.close();
    unlocked = null;
    say("device-status", "");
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

  // The Ledger OpenPGP app over WebHID. APDUs travel in Ledger HID frames: 64-byte reports, channel 0x0101,
  // tag 0x05, a sequence number, the APDU length before the first chunk.
  const bytes = (hex) => Uint8Array.from(hex.match(/../g), (h) => parseInt(h, 16));
  const cat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };
  const sw4 = (sw) => sw.toString(16).toUpperCase().padStart(4, "0");
  // "Confirm only" PIN mode: the app takes its default user PIN (public) and asks "Confirm PIN" on the
  // device; the Ledger's own PIN, entered on the device, is the knowledge factor.
  const DEFAULT_PW1 = new TextEncoder().encode("123456");

  class LedgerCard {
    constructor(dev) { this.dev = dev; this.queue = Promise.resolve(); }
    close() { this.dev.close().catch(() => {}); }
    exchange(apdu) { // one APDU at a time
      const run = this.queue.then(() => this.send(apdu));
      this.queue = run.catch(() => {});
      return run;
    }
    async send(apdu) {
      const data = cat(new Uint8Array([apdu.length >> 8, apdu.length & 0xff]), apdu);
      const chunks = [];
      let total = null, got = 0, resolve, reject;
      const done = new Promise((res, rej) => { resolve = res; reject = rej; });
      const onReport = (ev) => {
        const r = new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength);
        if (r[0] !== 0x01 || r[1] !== 0x01 || r[2] !== 0x05) return reject(new Error("unexpected HID frame"));
        let body = r.subarray(5);
        if (total === null) { total = (body[0] << 8) | body[1]; body = body.subarray(2); }
        chunks.push(body);
        got += body.length;
        if (got >= total) resolve();
      };
      this.dev.addEventListener("inputreport", onReport);
      try {
        for (let off = 0, seq = 0; off < data.length || seq === 0; seq++) {
          const chunk = data.subarray(off, off + 59);
          const frame = new Uint8Array(64);
          frame.set([0x01, 0x01, 0x05, seq >> 8, seq & 0xff]);
          frame.set(chunk, 5);
          off += chunk.length;
          await this.dev.sendReport(0, frame);
        }
        await done;
      } finally {
        this.dev.removeEventListener("inputreport", onReport);
      }
      const resp = cat(...chunks).subarray(0, total);
      return { data: resp.subarray(0, resp.length - 2), sw: (resp[resp.length - 2] << 8) | resp[resp.length - 1] };
    }
    async publicKey() { // the decryption key's public key: no PIN, no approval
      const r = await this.exchange(bytes("00478100" + "02b800" + "00"));
      if (r.sw !== 0x9000) throw new Error(`the Ledger did not give its key (status ${sw4(r.sw)})`);
      const i = r.data.indexOf(0x86);
      let pub = i < 0 ? new Uint8Array() : r.data.subarray(i + 2, i + 2 + r.data[i + 1]);
      if (pub.length === 33 && pub[0] === 0x40) pub = pub.subarray(1);
      if (pub.length !== 32) throw new Error("the Ledger's decryption key is not an X25519 key");
      return pub;
    }
    async ecdh(point) {
      const status = await this.exchange(bytes("0020008200")); // PIN status: uses no try
      if (status.sw !== 0x9000) {
        const tries = (status.sw & 0xfff0) === 0x63c0 ? status.sw & 0xf : null;
        if (tries === null || tries < 2) {
          throw new Error(`the OpenPGP user PIN has ${tries ?? "an unknown number of"} tries left: `
            + "not sending the default PIN (unblock it on a computer first)");
        }
        say("device-status", 'On the Ledger: approve "Confirm PIN".');
        const v = await this.exchange(cat(bytes("0020008206"), DEFAULT_PW1));
        if (v.sw !== 0x9000) throw new Error(`PIN not confirmed on the Ledger (status ${sw4(v.sw)})`);
      }
      say("device-status", 'On the Ledger: approve "Decrypt?".');
      const r = await this.exchange(cat(bytes("002a8086" + "27a625" + "7f4922" + "8620"), point, new Uint8Array([0])));
      say("device-status", "");
      if (r.sw !== 0x9000 || r.data.length !== 32) throw new Error(`the Ledger did not decrypt (status ${sw4(r.sw)})`);
      return r.data;
    }
  }

  // age's X25519 identity (as in typage), with the scalar multiplication done by the Ledger.
  function cardIdentity(card, pub) {
    const label = new TextEncoder().encode("age-encryption.org/v1/X25519");
    return {
      async unwrapFileKey(stanzas) {
        for (const s of stanzas) {
          if (s.args.length < 1 || s.args[0] !== "X25519") continue;
          if (s.args.length !== 2) throw new Error("invalid X25519 stanza");
          const share = age.base64nopad.decode(s.args[1]);
          if (share.length !== 32) throw new Error("invalid X25519 stanza");
          const secret = await card.ecdh(share);
          if (secret.every((b) => b === 0)) throw new Error("invalid X25519 share");
          const key = age.hkdf(age.sha256, secret, cat(share, pub), label, 32);
          if (s.body.length !== 32) continue;
          try {
            return age.chacha20poly1305(key, new Uint8Array(12)).decrypt(s.body);
          } catch {
            continue; // a stanza for another recipient
          }
        }
        return null;
      },
    };
  }

  async function unlockCard() {
    if (!navigator.hid) return say("unlock-status", "This browser has no WebHID: use Chrome or Chromium, or the passphrase.");
    say("unlock-status", "Choose the Ledger (its OpenPGP app open)…");
    try {
      const [dev] = await navigator.hid.requestDevice({ filters: [{ vendorId: 0x2c97 }] });
      if (!dev) return say("unlock-status", "No device chosen.");
      if (!dev.opened) await dev.open();
      const card = new LedgerCard(dev);
      try {
        const sel = await card.exchange(bytes("00a4040006d27600012401"));
        if (sel.sw !== 0x9000) throw new Error(`no OpenPGP app answers (status ${sw4(sel.sw)}): open it on the Ledger`);
        const pub = await card.publicKey();
        const known = config.cardRecipients.map((r) => age.bech32.decodeToBytes(r).bytes);
        if (!known.some((k) => k.length === pub.length && k.every((b, i) => b === pub[i]))) {
          throw new Error("this Ledger's key is not a recipient of the kit's card files");
        }
        const d = new age.Decrypter();
        d.addIdentity(cardIdentity(card, pub));
        setUnlocked({ route: "card", label: "the Ledger (key on the device)", decrypter: d, card },
          "the Ledger (key on the device)");
      } catch (e) {
        card.close();
        throw e;
      }
    } catch (e) {
      say("unlock-status", `Not unlocked: ${e.message}`);
    }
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
  const hasCard = Object.keys(config.entries).some((n) => has(n, "card")) && config.cardRecipients.length > 0;
  $("card-route").hidden = !hasCard;
  if (hasCard && !navigator.hid) {
    $("unlock-card").disabled = true;
    say("card-note", "This browser has no WebHID (Firefox, Safari): use Chrome or Chromium, or the passphrase below.");
  }
  $("unlock-card").addEventListener("click", unlockCard);
  $("unlock-ledger").addEventListener("click", unlockLedger);
  $("passphrase").addEventListener("keydown", (ev) => { if (ev.key === "Enter") unlockLedger(); });
  $("lock").addEventListener("click", lock);
  $("test-start").addEventListener("click", testSlots);
  $("reveal").addEventListener("click", reveal);
  $("hide").addEventListener("click", hideSecret);
  addEventListener("pagehide", lock);
})();

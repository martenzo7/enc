// The page for "encd serve --web". No libraries. Text from the
// vault is only ever inserted as text, never as HTML.
"use strict";

const app = document.getElementById("app");
let token = sessionStorage.getItem("enc-token") || "";
let status = null; // the last answer from /api/status
let entries = []; // names and users, never secrets
let selected = null; // id of the entry that is shown
let filter = "";
let busy = false;
let stickSeen = 0; // USB keys the login page already knows about
let clipboardTimer = 0;
let sticksWhileOpen = 0; // at the last look
let keyFile = null; // on a server: the chosen enc.key that logged us in

/* ---- helpers ---- */

// h("button", {class: "main", onclick: f}, "Save") makes an element
function h(tag, props, ...children) {
  const e = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key.startsWith("on")) e.addEventListener(key.slice(2), value);
    else if (value === true) e.setAttribute(key, "");
    else if (value !== false && value != null) e.setAttribute(key, value);
  }
  e.append(...children.flat().filter((c) => c != null && c !== false));
  return e;
}

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const show = (...nodes) => app.replaceChildren(...nodes);

let toastTimer = 0;
function toast(text) {
  const t = document.getElementById("toast");
  t.textContent = text;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 4500);
}

async function api(name, fields = {}) {
  let response;
  try {
    response = await fetch("/api/" + name, {
      method: "POST",
      headers: { "X-Enc-Token": token },
      body: new URLSearchParams(fields).toString(),
    });
  } catch {
    showStopped();
    throw { handled: true };
  }
  const data = await response.json().catch(() => ({ code: "", error: "enc sent an answer this page does not understand." }));
  if (response.ok) return data;
  if (data.code === "locked") {
    await showLogin(data.error);
    throw { handled: true };
  }
  throw { code: data.code, message: data.error, wait: data.wait };
}

// Run an action once at a time, and put its problem into the given element.
function action(problem, run) {
  return async (event) => {
    if (event) event.preventDefault();
    if (busy) return;
    busy = true;
    if (problem) problem.textContent = "";
    const button = event && (event.submitter || event.currentTarget);
    if (button) button.disabled = true;
    try {
      await run(event);
    } catch (e) {
      if (!e.handled) {
        if (!e.message) throw e;
        if (problem) problem.textContent = e.message;
        else toast(e.message);
      }
    } finally {
      busy = false;
      if (button) button.disabled = false;
    }
  };
}

async function copy(text, what) {
  await navigator.clipboard.writeText(text);
  toast(`${what} copied. The clipboard is cleared in 30 seconds.`);
  clearTimeout(clipboardTimer);
  clipboardTimer = setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
}

function passwordInput(props) {
  return h("input", { type: "password", autocomplete: "off", required: true, maxlength: 4096, ...props });
}

/* ---- the lock and the login page ---- */

const SHACKLE = "   .-------.\n  /  .---.  \\\n  |  |   |  |\n  |  |   |  |";
const BODY = ".-'--'---'--'-.\n|     (_)     |\n|     | |     |\n|     '-'     |\n'-------------'";
const STICK = "     .---.\n     |   |\n   .-'---'-.\n   |  usb  |\n   |       |\n   '-------'";

function lockArt() {
  const ink = (text) => h("span", { class: "ink" }, text);
  return h("div", { class: "lock", "aria-hidden": "true" },
    h("pre", { class: "shackle" }, ink(SHACKLE)),
    h("pre", { class: "body" }, ink(BODY)),
    h("pre", { class: "stick" }, STICK));
}

// The sea of cipher text behind the lock. ripple() sends a wave out from the
// lock: a small one for each key you press, a big one when the vault opens.
const sea = { waves: [], canvas: null };
const calm = matchMedia("(prefers-reduced-motion: reduce)");

function ripple(size, color = "143,225,255") {
  if (!calm.matches) sea.waves.push({ born: performance.now(), size, color });
}

function cipherSea() {
  const canvas = h("canvas", { class: "sea", "aria-hidden": "true" });
  const glyphs = "0123456789abcdef{}[]<>/|=+*#%&$?;:";
  const w = 19, line = 24;
  let cells = [], columns = 0, rows = 0, last = 0;
  sea.canvas = canvas;
  sea.waves = [];

  function resize() {
    const scale = devicePixelRatio || 1;
    canvas.width = canvas.clientWidth * scale;
    canvas.height = canvas.clientHeight * scale;
    columns = Math.ceil(canvas.clientWidth / w);
    rows = Math.ceil(canvas.clientHeight / line);
    cells = Array.from({ length: columns * rows }, () => [glyphs[Math.random() * glyphs.length | 0], Math.random()]);
    const c = canvas.getContext("2d");
    c.setTransform(scale, 0, 0, scale, 0, 0);
    c.font = "600 15px ui-monospace, 'DejaVu Sans Mono', monospace";
  }
  function draw(time) {
    if (!canvas.isConnected) return;
    if (!calm.matches) requestAnimationFrame(draw);
    if (time - last < 40 && last) return; // 25 pictures a second are plenty
    last = time;
    if (canvas.clientWidth && Math.ceil(canvas.clientWidth / w) !== columns) resize();
    const c = canvas.getContext("2d");
    c.clearRect(0, 0, canvas.clientWidth, canvas.clientHeight);
    const lock = document.querySelector(".lock");
    const box = lock ? lock.getBoundingClientRect() : { left: 0, top: 0, width: 0, height: 0 };
    const cx = box.left + box.width / 2, cy = box.top + box.height / 2.6;
    sea.waves = sea.waves.filter((v) => time - v.born < 2600);
    for (let y = 0; y < rows; y++) {
      for (let x = 0; x < columns; x++) {
        const cell = cells[y * columns + x];
        if (Math.random() < 0.006) cell[0] = glyphs[Math.random() * glyphs.length | 0];
        const px = x * w, py = y * line + 16;
        const far = Math.hypot(px - cx, py - cy);
        // a slow swell, darker close to the lock so that it stands out
        let light = (0.13 + 0.1 * Math.sin(x * 0.35 + y * 0.5 + time / 1700) * cell[1]) * Math.min(1, far / 420);
        let color = y % 7 === x % 5 ? "255,143,208" : "164,146,255";
        for (const v of sea.waves) {
          const front = (time - v.born) * 0.55, off = Math.abs(far - front);
          const hit = off < 60 ? (1 - off / 60) * v.size * (1 - (time - v.born) / 2600) : 0;
          if (hit > light) { light = hit; color = v.color; }
        }
        if (light < 0.03) continue;
        c.fillStyle = `rgba(${color},${light})`;
        c.fillText(cell[0], px, py);
      }
    }
  }
  requestAnimationFrame((time) => { resize(); draw(time); });
  return canvas;
}

function door(lock, ...form) {
  return h("main", { class: "door", onkeydown: () => ripple(0.4) },
    cipherSea(),
    h("div", { class: "lockside" }, lock),
    h("div", { class: "formside" }, ...form));
}

async function enter(lock) {
  lock.classList.remove("checking");
  lock.classList.add("opened");
  ripple(1);
  ripple(0.8, "255,143,208");
  await sleep(800);
  location.hash = "";
  selected = null;
  filter = "";
  await showHome();
}

let watchLogin = null; // set while the login page is shown

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const KEY_MAGIC = "ENCUSBK1"; // enc.key: this, 16 bytes of id, 32 bytes of key

async function readKeyFile(file) {
  const bytes = new Uint8Array(await file.slice(0, 57).arrayBuffer());
  if (bytes.length !== 56 || String.fromCharCode(...bytes.slice(0, 8)) !== KEY_MAGIC)
    throw { message: "That is not an enc.key file. It is in the top folder of your USB stick." };
  return { key_id: toHex(bytes.slice(8, 24)), key: toHex(bytes.slice(24)) };
}

// A button that opens the file picker and hands the key to use().
function keyFileButton(text, problem, use) {
  const input = h("input", { type: "file", hidden: true, "aria-label": text, onchange: action(problem, async () => {
    const file = input.files[0];
    if (!file) return;
    const key = await readKeyFile(file);
    input.value = "";
    await use(key, file);
  }) });
  return [input, h("button", { type: "button", onclick: () => input.click() }, text)];
}

async function showLogin(message = "", tryStick = false) {
  watchLogin = null;
  entries = [];
  status = await api("status");
  token = "";
  keyFile = null;
  sessionStorage.removeItem("enc-token");
  sessionStorage.removeItem("enc-stick");
  const lock = lockArt();
  const problem = h("p", { class: "problem", role: "alert" }, message);
  const user = h("input", { value: localStorage.getItem("enc-user") || "", required: true, maxlength: 32, autocapitalize: "none", spellcheck: "false", autocomplete: "username" });
  const password = passwordInput({});

  async function login(fields) {
    if (!user.value.trim()) { user.focus(); throw { message: "Enter your user name first." }; }
    lock.classList.remove("wrong");
    try {
      token = (await api("login", { user: user.value.trim(), ...fields })).token;
    } catch (e) {
      lock.classList.remove("checking");
      lock.classList.add("wrong");
      throw e;
    }
    await welcome(user.value.trim());
  }
  async function welcome(name) {
    sessionStorage.setItem("enc-token", token);
    localStorage.setItem("enc-user", name);
    password.value = "";
    watchLogin = null;
    await enter(lock);
  }

  // If the server is this computer, it sees the stick by itself.
  const usbText = h("p", {});
  const usbButton = h("button", { type: "button", onclick: action(problem, () => useStick()) }, "Log in with USB key");
  function showUsb(count) {
    lock.classList.toggle("has-stick", count > 0);
    usbButton.hidden = count === 0;
    usbText.textContent = count > 0 ? "Your USB key is plugged in." : "Or plug in your USB key. It logs you in by itself.";
  }
  async function useStick() {
    lock.classList.remove("wrong");
    lock.classList.add("checking");
    usbText.textContent = "Checking your USB key";
    usbButton.hidden = true;
    let answer;
    try {
      const started = performance.now();
      // Until the tick or cross of the popup, or long enough to see our lock.
      const inStep = (wait = 0) => sleep(Math.max(wait, 900 - (performance.now() - started)));
      answer = await api("login-stick", { user: user.value.trim() }).catch(async (e) => {
        await inStep(e.wait);
        throw e;
      });
      await inStep(answer.wait);
    } catch (e) {
      lock.classList.remove("checking");
      showUsb(stickSeen);
      throw e;
    }
    token = answer.token;
    await welcome(answer.user);
  }
  show(door(lock,
    h("h1", {}, "Log in to your vault"),
    h("p", { class: "soft" }, "Use your name on this server and your vault's master password."),
    h("form", { onsubmit: action(problem, () => login({ password: password.value })) },
      h("label", {}, "User name", user),
      h("label", {}, "Master password", password),
      problem,
      h("div", {}, h("button", { class: "main" }, "Log in"))),
    status.local ? h("div", { class: "usbline" }, usbText, h("div", {}, usbButton)) : h("div", { class: "usbline" },
      h("p", {}, "Or plug in your USB key and choose the file enc.key on it."),
      h("div", {}, keyFileButton("Log in with USB key", problem, async (key, file) => {
        lock.classList.add("checking");
        await sleep(900);
        await login(key);
        keyFile = file; // unplugging it logs out
        sessionStorage.setItem("enc-stick", "1");
      })))));
  (user.value ? password : user).focus();
  if (!status.local) return;

  showUsb(status.usb);
  stickSeen = tryStick ? 0 : status.usb;
  watchLogin = async (s) => {
    if (busy) return;
    const plugged = s.usb > stickSeen;
    stickSeen = s.usb;
    showUsb(s.usb);
    if (plugged) await action(problem, useStick)();
  };
  if (tryStick) await watchLogin(status);
}

function showStopped() {
  watchLogin = null;
  show(door(lockArt(),
    h("h1", {}, "The server is not answering"),
    h("p", { class: "soft" }, "If it was stopped, your vault is locked. When it runs again, reload this page."),
    h("div", {}, h("button", { class: "main", onclick: () => location.reload() }, "Reload"))));
}

/* ---- pages of an open vault ---- */

const PAGES = { "": ["Secrets", showSecrets], keys: ["Password and USB", showKeys] };

async function showHome() {
  watchLogin = null;
  status = await api("status");
  if (!status.open) return showLogin();
  sticksWhileOpen = status.usb;
  entries = (await api("entries")).entries;
  const pages = Object.entries(PAGES);
  const page = pages.some(([key]) => key === location.hash.slice(1)) ? location.hash.slice(1) : "";
  const content = h("main", {});
  show(h("div", { class: "frame" },
    h("header", {},
      h("div", { class: "vault" }, h("img", { src: "/icon.svg", alt: "" }), h("span", {}, title())),
      h("nav", { "aria-label": "Pages" }, pages.map(([key, [text]]) =>
        h("a", { href: "#" + key, "aria-current": key === page && "page" }, text))),
      h("div", { class: "actions" },
        h("button", { onclick: action(null, lockNow) }, "Log out"))),
    content));
  PAGES[page][1](content);
}

// The path is users/<name>/vault.
const title = () => status.path.split("/")[1];

async function lockNow() {
  await api("lock");
  await showLogin();
  toast("Logged out.");
}

// Each box has its own colour and pattern, made from its name, so that you find
// it again at a glance. The pattern says nothing about the secret.
function boxLook(name) {
  let n = 2166136261;
  for (const c of name) n = Math.imul(n ^ c.codePointAt(0), 16777619) >>> 0;
  const hue = n % 6, marks = ["::", "[]", "<>", "##", "//", "++", "()", "=="];
  const mark = marks[(n >>> 5) % marks.length], mirror = { "<": ">", ">": "<", "[": "]", "]": "[", "(": ")", ")": "(", "/": "\\" };
  const flip = (t) => [...t].reverse().map((c) => mirror[c] || c).join("");
  let bits = n, pattern = "";
  for (let row = 0; row < 4; row++) {
    let left = "";
    for (let i = 0; i < 3; i++) {
      bits = Math.imul(bits ^ (bits >>> 13), 1540483477) >>> 0;
      left += (bits >>> 9) & 1 ? mark : "  ";
    }
    pattern += left + flip(left) + "\n";
  }
  return { hue, pattern };
}

function showSecrets(main) {
  const list = h("ul", { class: "wall" });
  const count = h("p", { class: "soft" });
  const search = h("input", { type: "search", placeholder: "Search by name or user", "aria-label": "Search", value: filter,
    oninput: () => { filter = search.value; fill(); } });
  const detail = h("aside", { class: "detail", "aria-label": "Secret" });
  main.className = "secrets";

  function fill() {
    const words = filter.toLowerCase();
    const found = entries.filter((e) => (e.name + "\n" + e.user).toLowerCase().includes(words));
    count.textContent = filter ? `${found.length} of ${entries.length} match` : entries.length === 1 ? "1 box" : `${entries.length} boxes`;
    list.replaceChildren(...found.map((e) => {
      const look = boxLook(e.name);
      return h("li", {}, h("button", { class: `entry hue${look.hue}`, "data-id": e.id, onclick: () => open(e.id) },
        h("span", { class: "name" }, e.name),
        h("span", { class: "user" }, e.user || "No user"),
        h("span", { class: "pattern", "aria-hidden": "true" }, look.pattern),
        h("span", { class: "hole", "aria-hidden": "true" })));
    }));
    if (found.length === 0) list.append(h("li", { class: "none" },
      h("h2", {}, entries.length ? "No box matches" : "This vault is empty"),
      h("p", { class: "soft" }, entries.length ? "Try another word." : "Every secret you add gets its own box here."),
      entries.length === 0 && h("button", { class: "main", onclick: () => edit(null) }, "Add the first secret")));
    mark();
  }
  // Change only the class, so that the door is seen swinging.
  function mark() {
    for (const box of list.querySelectorAll(".entry")) {
      box.classList.toggle("open", box.dataset.id === selected);
      box.setAttribute("aria-expanded", box.dataset.id === selected);
    }
  }
  function open(id) {
    if (id !== null && id === selected && main.classList.contains("has-detail") && !detail.querySelector("form")) id = null;
    selected = id;
    mark();
    const e = entries.find((x) => x.id === id);
    main.classList.toggle("has-detail", !!e);
    detail.replaceChildren(...(e ? view(e) : []));
  }
  const back = () => h("button", { class: "plain back", onclick: () => open(null) }, "Close");

  function view(e) {
    const value = h("span", { class: "value secret" }, "••••••••••••");
    let shown = false;
    const toggle = h("button", { onclick: action(null, async () => {
      shown = !shown;
      value.textContent = shown ? (await api("reveal", { id: e.id })).secret : "••••••••••••";
      toggle.textContent = shown ? "Hide" : "Show";
    }) }, "Show");
    return [back(), h("h1", {}, e.name),
      h("dl", { class: "field" },
        h("dt", {}, "User"),
        h("dd", {}, h("span", { class: "value" }, e.user || "None"),
          e.user && h("button", { onclick: action(null, () => copy(e.user, "User")) }, "Copy")),
        h("dt", {}, "Secret"),
        h("dd", {}, value, toggle,
          h("button", { onclick: action(null, async () => copy((await api("reveal", { id: e.id })).secret, "Secret")) }, "Copy"))),
      h("div", { class: "row" },
        h("button", { onclick: () => edit(e) }, "Edit"),
        h("button", { class: "danger", onclick: () => confirmDelete(e) }, "Delete"))];
  }

  function edit(e) {
    const problem = h("p", { class: "problem", role: "alert" });
    const name = h("input", { value: e ? e.name : "", required: true, maxlength: 4096, placeholder: "github" });
    const user = h("input", { value: e ? e.user : "", maxlength: 4096, autocomplete: "off" });
    const secret = passwordInput({ required: !e, placeholder: e ? "Leave empty to keep it" : "" });
    const save = action(problem, async () => {
      const fields = { name: name.value, user: user.value };
      if (e) fields.id = e.id;
      if (secret.value) fields.secret = secret.value;
      await api("save", fields);
      entries = (await api("entries")).entries;
      const now = entries.find((x) => x.name === name.value);
      filter = search.value = "";
      selected = null;
      fill();
      open(now ? now.id : null);
      toast("Saved.");
    });
    if (!e) selected = null;
    mark();
    main.classList.add("has-detail");
    detail.replaceChildren(
      h("h1", {}, e ? "Edit " + e.name : "Add a secret"),
      h("form", { onsubmit: save },
        h("label", {}, "Name", name),
        h("label", {}, "User (optional)", user),
        h("label", {}, "Secret", secret),
        h("div", { class: "row" },
          h("button", { type: "button", onclick: action(problem, async () => {
            secret.value = (await api("generate")).text;
            secret.type = "text";
            secret.className = "secret";
          }) }, "Generate"),
          h("button", { type: "button", onclick: () => { secret.type = secret.type === "text" ? "password" : "text"; secret.className = "secret"; } }, "Show or hide")),
        problem,
        h("div", { class: "row" },
          h("button", { class: "main" }, "Save"),
          h("button", { type: "button", class: "plain", onclick: () => open(e ? e.id : null) }, "Cancel"))));
    name.focus();
  }

  function confirmDelete(e) {
    const d = h("dialog", {},
      h("h2", {}, `Delete ${e.name}?`),
      h("p", { class: "soft" }, "It cannot be brought back."),
      h("form", { method: "dialog" }, h("div", { class: "row" },
        h("button", { value: "" }, "Keep it"),
        h("button", { value: "yes", class: "danger" }, "Delete"))));
    d.addEventListener("close", async () => {
      d.remove();
      if (d.returnValue !== "yes") return;
      await action(null, async () => {
        await api("delete", { id: e.id });
        entries = (await api("entries")).entries;
        open(null);
        fill();
        toast("Deleted.");
      })();
    });
    document.body.append(d);
    d.showModal();
  }

  main.append(
    h("div", { class: "vaultroom" },
      h("div", { class: "top" },
        h("div", {}, h("h1", {}, "Your secrets"), count),
        h("div", { class: "tools" }, search, h("button", { class: "main", onclick: () => edit(null) }, "Add a secret"))),
      list),
    detail);
  const again = selected;
  selected = null;
  fill();
  if (entries.some((e) => e.id === again)) open(again);
}

function showKeys(main) {
  main.className = "page";
  const problem1 = h("p", { class: "problem", role: "alert" });
  const problem2 = h("p", { class: "problem", role: "alert" });
  const problem3 = h("p", { class: "problem", role: "alert" });
  const old = passwordInput({}), first = passwordInput({}), second = passwordInput({});
  const removePassword = passwordInput({});
  const sticks = h("div", { class: "row" });
  const count = status.keys;

  const change = action(problem1, async () => {
    if (first.value !== second.value) throw { message: "The new passwords do not match." };
    const { removed } = await api("passwd", { old: old.value, new: first.value });
    await showHome();
    toast(removed > 0 ? `Password changed. ${removed} USB key(s) no longer work.` : "Password changed.");
  });
  const remove = action(problem3, async () => {
    await api("keys-remove", { password: removePassword.value });
    await showHome();
    toast("Only the password opens this vault now.");
  });
  async function addKey(key) {
    await api("key-add", key);
    await showHome();
    toast("USB key added. Keep the password somewhere safe in case the stick breaks.");
  }
  // The stick is plugged into this computer, not into the server, so the key
  // file is made here and saved by the browser.
  const makeKey = action(problem2, async () => {
    const random = crypto.getRandomValues(new Uint8Array(48));
    const file = new Blob([KEY_MAGIC, random]);
    const url = URL.createObjectURL(file);
    h("a", { href: url, download: "enc.key" }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    await addKey(await readKeyFile(file));
    toast("Move enc.key from your downloads to the top folder of the USB stick.");
  });
  sticks.append(...keyFileButton("Add a stick that has enc.key", problem2, addKey),
    h("button", { onclick: makeKey }, "Make a key for a new stick"));

  main.append(
    h("h1", {}, "Password and USB"),
    h("p", { class: "soft" }, "The password and each USB key open this vault on their own."),
    h("section", {},
      h("h2", {}, "USB keys"),
      h("p", {}, count === 0 ? "No USB key opens this vault yet." : count === 1 ? "One USB key opens this vault." : `${count} USB keys open this vault.`),
      sticks, problem2,
      h("p", { class: "soft" }, "Keep the stick away from copies of the vault: whoever has both can open it.")),
    count > 0 && h("section", {},
      h("h2", {}, "Remove all USB keys"),
      h("p", {}, "For example after losing one. Older copies of the vault still open with it."),
      h("form", { onsubmit: remove },
        h("label", {}, "Master password", removePassword), problem3,
        h("div", {}, h("button", { class: "danger" }, "Remove all USB keys")))),
    h("section", {},
      h("h2", {}, "Change the master password"),
      h("p", {}, "All USB keys stop working. Add the ones you want to keep again afterwards."),
      h("form", { onsubmit: change },
        h("label", {}, "Current password", old),
        h("label", {}, "New password", first),
        h("label", {}, "Repeat the new password", second),
        problem1,
        h("div", {}, h("button", { class: "main" }, "Change password")))));
}

/* ---- start ---- */

window.addEventListener("hashchange", () => {
  if (token && status && status.open) action(null, showHome)();
});

// Show the login page even if a question is open.
async function leave(message) {
  document.querySelectorAll("dialog").forEach((d) => d.close());
  while (busy) await sleep(50);
  if (status && status.open) await showLogin(message);
}

// A server elsewhere cannot see the stick, but this page can: its file is unreadable
// once the stick is gone.
async function watchKeyFile() {
  for (;;) {
    await sleep(1000);
    if (!keyFile || !status || !status.open) continue;
    try {
      await keyFile.slice(0, 1).arrayBuffer();
    } catch {
      keyFile = null;
      try {
        await api("lock");
        await leave("Logged out: your USB key was unplugged.");
      } catch (e) {
        if (!e.handled) throw e;
      }
    }
  }
}

// Notice USB sticks, and being logged out.
async function poll() {
  for (;;) {
    await sleep(status && !status.local ? 15000 : 1000);
    const open = status && status.open;
    if (!(token || (status && status.local)) || (document.hidden && !open) || !(watchLogin || open)) continue;
    try {
      const s = await api("status");
      if (!watchLogin && status && status.open && !s.open) {
        await leave(s.local && s.usb < sticksWhileOpen ? "Logged out: your USB key was unplugged." : "Logged out after 5 minutes without use.");
        continue;
      }
      if (busy) continue;
      sticksWhileOpen = s.usb;
      if (watchLogin) await watchLogin(s);
    } catch (e) {
      if (!e.handled) throw e;
      if (!watchLogin) status = null;
    }
  }
}

// Reading or typing counts as use, so the vault does not lock meanwhile.
let lastTouch = 0;
for (const type of ["pointermove", "keydown"]) {
  addEventListener(type, () => {
    if (!status || !status.open || busy || Date.now() - lastTouch < 30000) return;
    lastTouch = Date.now();
    api("touch").catch(() => {});
  }, { passive: true });
}

async function start() {
  try {
    status = await api("status");
    if (status.open && sessionStorage.getItem("enc-stick")) {
      await api("lock"); // after a reload we can no longer watch the stick
      await showLogin("The page was reloaded, so choose your USB key again.");
    } else if (status.open) await showHome();
    else await showLogin("", true);
  } catch (e) {
    if (!e.handled) throw e;
  }
}

start().then(() => { poll(); watchKeyFile(); });

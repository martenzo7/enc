// Started by test_page.sh. Drives Chromium through its debugging protocol.
import { spawn, execFileSync } from "node:child_process";
import { writeFileSync, readFileSync, copyFileSync, existsSync } from "node:fs";

const [bin, browserPath, port, shots] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let checks = 0;
const children = [];
process.on("exit", () => children.forEach((c) => c.kill("SIGKILL")));

function start(command, args) {
  const c = spawn(command, args, { stdio: ["ignore", "ignore", "pipe"] });
  c.text = "";
  c.stderr.on("data", (d) => (c.text += d));
  children.push(c);
  return c;
}
async function until(what, test) {
  checks++;
  for (let i = 0; i < 150; i++) {
    try { if (await test()) return; } catch { /* the page is being redrawn */ }
    await sleep(100);
  }
  console.log("FAILED: " + what);
  console.log(await js("document.body.innerText").catch(() => ""));
  await shot("failed");
  process.exit(1);
}

// a server with an empty vault, and a stick with a key that is not for it yet
const secret = { env: { ...process.env, ENC_PASSWORD: "pw" }, stdio: "ignore" };
const plug = () => { execFileSync("mount", ["-t", "tmpfs", "/dev/pretend", "/mnt"]); if (existsSync("enc.key")) copyFileSync("enc.key", "/mnt/enc.key"); };
const unplug = () => { if (existsSync("/mnt/enc.key")) copyFileSync("/mnt/enc.key", "enc.key"); execFileSync("umount", ["/mnt"]); };
execFileSync(bin + "/encd", ["init", "srv"], { stdio: "ignore" });
execFileSync(bin + "/encd", ["add", "srv", "osman", "00".repeat(31) + "09"], { stdio: "ignore" });
for (const name of ["my.vault", "scratch.vault"]) execFileSync(bin + "/enc", ["init", name], secret);
copyFileSync("my.vault", "srv/users/osman/vault");
plug(); execFileSync(bin + "/enc", ["usb-add", "scratch.vault", "/mnt"], secret); unplug();

const chrome = start(browserPath, ["--headless=new", "--no-sandbox", "--disable-gpu", "--remote-debugging-port=0",
  "--user-data-dir=" + process.cwd() + "/chrome", "--window-size=1280,800", "about:blank"]);
await until("Chromium starts", () => /ws:\/\//.test(chrome.text));
const debugPort = chrome.text.match(/ws:\/\/[^:]+:(\d+)/)[1];
const target = (await (await fetch(`http://127.0.0.1:${debugPort}/json`)).json()).find((t) => t.type === "page");
const socket = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => (socket.onopen = r));
let next = 0;
const waiting = new Map(), errors = [];
socket.onmessage = (m) => {
  const d = JSON.parse(m.data);
  const reply = waiting.get(d.id);
  if (typeof reply === "function") { waiting.delete(d.id); reply(d); }
  if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
  if (d.method === "Log.entryAdded" && d.params.entry.source === "security") errors.push(d.params.entry.text);
};
const send = (method, params = {}) => new Promise((r) => { waiting.set(++next, r); socket.send(JSON.stringify({ id: next, method, params })); });
async function js(code) {
  const { result } = await send("Runtime.evaluate", { expression: code, awaitPromise: true });
  if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description);
  return result.result.value;
}
async function shot(name) {
  if (!shots) return;
  const { result } = await send("Page.captureScreenshot");
  writeFileSync(`${shots}/${name}.png`, Buffer.from(result.data, "base64"));
}
const sees = (text) => until(`'${text}' is on the page`, () => js(`document.body.innerText.includes(${JSON.stringify(text)})`));
const type = (label, text) => js(`{
  const l = [...document.querySelectorAll("label")].find((l) => l.innerText.startsWith(${JSON.stringify(label)}));
  l.querySelector("input").value = ${JSON.stringify(text)}; }`);
const click = (text) => js(`{
  const all = [...document.querySelectorAll("dialog button, button, nav a")].filter((b) => b.offsetParent && b.innerText.trim().startsWith(${JSON.stringify(text)}));
  const b = all.findLast((b) => b.innerText.trim() === ${JSON.stringify(text)}) || all.at(-1);
  if (!b) throw new Error("no button " + ${JSON.stringify(text)});
  b.click(); }`);
const size = (width, height, mobile = false) => send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile });
const theme = (value) => send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value }] });

await send("Page.enable"); await send("Runtime.enable"); await send("Log.enable");
const choose = async (path) => {
  const { result: doc } = await send("DOM.getDocument");
  const { result: input } = await send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "input[type=file]" });
  await send("DOM.setFileInputFiles", { nodeId: input.nodeId, files: [path] });
};

// a server elsewhere: a stick is a file that the visitor chooses
const server = start(bin + "/encd", ["serve", "srv", "127.0.0.1", String(+port + 4000), "--web", "--web-port", String(+port + 2000), "--web-origin", "https://vault.example.com"]);
await until("the server's page", () => /page at/.test(server.text));
await theme("light"); await size(1280, 800);
await send("Page.navigate", { url: `http://127.0.0.1:${+port + 2000}/` });
await sees("Log in to your vault"); await shot("1-login");
await type("User name", "osman"); await type("Master password", "wrong"); await click("Log in");
await sees("Wrong user name or password");
await type("Master password", "pw"); await click("Log in"); await sees("This vault is empty"); await shot("2-empty");

// secrets
for (const [name, user, secret] of [["github", "osman", "<b>hunter2</b>"], ["mail", "me@example.com", "x1"], ["bank", "osman", "x2"], ["<img src=x onerror=alert(1)>", "", "x3"]]) {
  await click("Add"); await until("the form", () => js(`document.querySelector(".detail form") !== null`));
  await type("Name", name); await type("User", user); await type("Secret", secret); await click("Save");
  await sees("Saved.");
  await until(name, () => js(`document.querySelector(".detail h1").innerText === ${JSON.stringify(name)}`));
}
checks++; if (await js(`document.querySelectorAll(".entry img").length`)) errors.push("a name was used as HTML");
await click("github"); await sees("••••"); await click("Show"); await sees("<b>hunter2</b>"); await shot("3-secrets");
await click("Edit"); await type("Name", "github.com"); await click("Save");
await until("renamed", () => js(`document.querySelector(".detail h1").innerText === "github.com"`));
await click("<img"); await click("Delete"); await sees("cannot be brought back"); await click("Delete");
await until("deleted", () => js(`document.querySelectorAll(".entry").length === 3`));


// USB keys
await click("Password and USB"); await sees("No USB key opens this vault yet");
plug(); await choose("/mnt/enc.key"); await sees("One USB key opens this vault"); await shot("4-usb"); unplug();
await sleep(1500);
checks++; if (!(await js(`document.body.innerText.includes("One USB key")`))) errors.push("a password login ended when the stick was unplugged");
await click("Secrets"); await sees("Your secrets"); await send("Page.reload"); await sees("Your secrets");
await click("Log out"); await sees("Log in to your vault");
plug(); await choose("/mnt/enc.key"); await sees("Your secrets");
await click("bank"); await click("Delete"); await sees("cannot be brought back"); // with a question open
unplug(); await sees("your USB key was unplugged");
checks++; if (await js(`document.body.innerText.includes("bank") || document.querySelector("dialog") !== null`)) errors.push("secrets still on the page after unplugging");
plug(); await choose("/mnt/enc.key"); await sees("Your secrets");
await send("Page.reload"); await sees("choose your USB key again"); unplug();
server.kill(); await type("Master password", "pw"); await click("Log in"); await sees("The server is not answering");

// the server is this computer: it sees the stick itself
await js("localStorage.clear()");
const near = start(bin + "/encd", ["serve", "srv", "127.0.0.1", String(+port + 6000), "--web", "--web-port", String(+port + 8000)]);
await until("the local server's page", () => /page at/.test(near.text));
await theme("dark");
await send("Page.navigate", { url: `http://127.0.0.1:${+port + 8000}/` });
await sees("It logs you in by itself"); await shot("5-login-local");
plug(); await sees("Checking your USB key"); await sleep(500); await shot("6-checking"); await sees("Your secrets"); await sees("osman");
await send("Page.reload"); await sees("Your secrets");
unplug(); await sees("your USB key was unplugged");
plug(); await sees("Your secrets");
await click("Log out"); await sees("Your USB key is plugged in"); await sleep(2500);
checks++; if (await js(`document.body.innerText.includes("Your secrets")`)) errors.push("it logged in by itself right after logging out");
await click("Log in with USB key"); await sees("Your secrets"); await click("Log out"); await sees("Log in to your vault");
await type("Master password", "pw"); await click("Log in"); await sees("Your secrets"); await sleep(1500); unplug(); await sleep(2500);
checks++; if (!(await js(`document.body.innerText.includes("Your secrets")`))) errors.push("a password login on the server ended when the stick was unplugged");
plug(); await click("Log out"); await sees("Your USB key is plugged in");
await send("Page.reload"); await sees("Your secrets"); // opening the page with the stick already in
unplug(); await sees("your USB key was unplugged");

// looks: dark and phone
await type("Master password", "pw"); await click("Log in"); await sees("Your secrets");
await click("github.com"); await sees("••••"); await sleep(600); await shot("7-secrets-dark");
await size(390, 780, true); await theme("light"); await sleep(300); await shot("8-phone");
checks++; if (await js("document.documentElement.scrollWidth > innerWidth")) errors.push("the phone page scrolls sideways");
await click("Log out"); await sees("Log in to your vault"); await shot("9-phone-login");
checks++; if (await js("document.documentElement.scrollWidth > innerWidth")) errors.push("the phone login scrolls sideways");

if (/ERROR|runtime error/.test(server.text + near.text)) errors.push(server.text + near.text);
near.kill();
errors.forEach((e) => console.log("FAILED: " + e));
console.log(`page: ${checks} checks, ${errors.length} failed`);
chrome.kill(); await new Promise((r) => chrome.on("exit", r)); await sleep(300);
process.exit(errors.length ? 1 : 0);

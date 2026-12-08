// Photographie les scénarios du rapport et l'interface web locale (Node 22 et Google Chrome).
//
//   cbom-scan --serve examples --port 8765            (dans un autre terminal)
//   python scripts/rapport/scenarios.py s.json
//   node scripts/rapport/captures.mjs s.json
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const OUT = join(ROOT, "docs/captures/rapport");
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const UI = process.env.CBOM_UI || "http://127.0.0.1:8765/";
const scenes = JSON.parse(readFileSync(process.argv[2], "utf8"));
const work = mkdtempSync(join(tmpdir(), "cbom-captures-"));
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const chrome = spawn(CHROME, ["--headless=new", "--remote-debugging-port=9334", "--hide-scrollbars",
  `--user-data-dir=${join(work, "profile")}`, "--no-first-run", "about:blank"], { stdio: "ignore" });

async function connect() {
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      const targets = await (await fetch("http://127.0.0.1:9334/json")).json();
      const page = targets.find((t) => t.type === "page");
      if (page) return new WebSocket(page.webSocketDebuggerUrl);
    } catch { /* Chrome démarre */ }
    await sleep(100);
  }
  throw new Error("Chrome injoignable");
}

const socket = await connect();
await new Promise((done) => socket.addEventListener("open", done));
let identifier = 0;
const pending = new Map();
socket.addEventListener("message", (event) => {
  const message = JSON.parse(event.data);
  pending.get(message.id)?.(message);
  pending.delete(message.id);
});
const send = (method, params = {}) => new Promise((done, fail) => {
  pending.set(++identifier, (m) => (m.error ? fail(new Error(m.error.message)) : done(m.result)));
  socket.send(JSON.stringify({ id: identifier, method, params }));
});
const evaluate = async (expression) => {
  const result = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception.description);
  return result.result.value;
};
const size = (width, height) => send("Emulation.setDeviceMetricsOverride",
  { width, height, deviceScaleFactor: 1.5, mobile: false });

async function shot(name, clip) {
  const params = { format: "jpeg", quality: 86 };
  if (clip) Object.assign(params, { clip: { ...clip, scale: 1 }, captureBeyondViewport: true });
  const { data } = await send("Page.captureScreenshot", params);
  writeFileSync(join(OUT, `${name}.jpg`), Buffer.from(data, "base64"));
}

async function show(html) {
  await send("Page.navigate", { url: "about:blank" });
  await sleep(150);
  await evaluate(`document.open(); document.write(${JSON.stringify(html)}); document.close();`);
  await sleep(200);
}

/** La hauteur de l'image suit celle du contenu. */
async function element(name, width, html) {
  await size(width, 600);
  await show(html);
  const height = await evaluate("Math.ceil(document.getElementById('cadre').getBoundingClientRect().height)");
  await shot(name, { x: 0, y: 0, width, height });
}

const terminal = (lines) => `<!doctype html><meta charset="utf-8"><style>
  body{margin:0;background:#0d1117;color:#c9d1d9}
  .bar{height:32px;background:#161b22;display:flex;align-items:center;gap:7px;padding:0 14px;border-bottom:1px solid #30363d}
  .dot{width:11px;height:11px;border-radius:6px}
  .screen{padding:12px 18px 16px;font:13px/1.36 Menlo,Consolas,monospace;white-space:pre}
  .screen div{min-height:1.36em}</style><div id="cadre"><div class="bar">
  <span class="dot" style="background:#ff5f57"></span><span class="dot" style="background:#febc2e"></span>
  <span class="dot" style="background:#28c840"></span></div>
  <div class="screen">${lines.map((l) => `<div>${l}</div>`).join("")}</div></div>`;

/** Rendu du commentaire Markdown produit par l'outil, à la manière d'une Pull Request. */
function markdown(text) {
  const inline = (s) => s.replace(/\\([\\`*_[\]|#~])/g, "$1").replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");
  let html = "", table = false;
  for (const line of text.split("\n")) {
    if (line.startsWith("<!--") || /^\|[-|: ]+\|$/.test(line)) continue;
    if (line.startsWith("|")) {
      const cells = line.slice(1, -1).split(/(?<!\\)\|/).map((c) => inline(c.trim()));
      html += (table ? "" : "<table>") + `<tr>${cells.map((c) => `<${table ? "td" : "th"}>${c}</${table ? "td" : "th"}>`).join("")}</tr>`;
      table = true;
      continue;
    }
    if (table) { html += "</table>"; table = false; }
    if (line.startsWith("### ")) html += `<h3>${inline(line.slice(4))}</h3>`;
    else if (line.startsWith("## ")) html += `<h2>${inline(line.slice(3))}</h2>`;
    else if (line.startsWith("- ")) html += `<li>${inline(line.slice(2))}</li>`;
    else if (line.startsWith("<details><summary>")) html += `<p>▸ <b>${line.replace(/<[^>]+>/g, "")}</b></p>`;
    else if (!line.startsWith("<") && line.trim()) html += `<p>${inline(line)}</p>`;
  }
  return `<!doctype html><meta charset="utf-8"><style>
    body{margin:0;background:#fff;color:#1f2328;font:14px/1.5 -apple-system,Segoe UI,sans-serif}
    #cadre{padding:18px} .carte{border:1px solid #d0d7de;border-radius:8px;overflow:hidden}
    .tete{background:#f6f8fa;border-bottom:1px solid #d0d7de;padding:9px 16px;color:#59636e}
    .corps{padding:4px 18px 14px} table{border-collapse:collapse;width:100%}
    th,td{border:1px solid #d0d7de;padding:5px 10px;text-align:left;vertical-align:top}
    h2{font-size:19px;border-bottom:1px solid #d8dee4;padding-bottom:5px} code{background:#eff1f3;padding:0 4px;border-radius:4px}
    </style><div id="cadre"><div class="carte"><div class="tete"><b>github-actions</b> a commenté la Pull Request</div>
    <div class="corps">${html}${table ? "</table>" : ""}</div></div></div>`;
}

async function web(name, folder, strict, selector) {
  await size(1180, 760);
  await send("Page.navigate", { url: UI });
  await sleep(900);
  if (folder) {
    await evaluate(`(() => { const t = document.getElementById("path"); t.value = ${JSON.stringify(folder)};
      t.dispatchEvent(new Event("input", { bubbles: true }));
      document.getElementById("strict").checked = ${strict};
      [...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "Analyser").click() })()`);
    await sleep(2500);
    await evaluate(`window.scrollTo(0, document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect().top + window.scrollY - 16)`);
    await sleep(200);
  }
  await shot(name);
}

rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });
try {
  await send("Page.enable");
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  for (const [name, lines] of Object.entries(scenes)) {
    if (name !== "commentaire") await element(`terminal-${name}`, 920, terminal(lines));
  }
  await element("commentaire-pr", 920, markdown(scenes.commentaire));
  await web("web-accueil", "", false, "");
  await web("web-transition", "transition", false, "#summary");
  await web("web-pqc", "pqc", false, "#summary");
  await web("web-strict", "transition", true, "#summary");
  console.log("captures écrites dans docs/captures/rapport/");
} finally {
  socket.close();
  chrome.kill();
  await sleep(500);
  rmSync(work, { recursive: true, force: true });
}

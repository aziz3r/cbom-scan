// Enregistre la démonstration : captures, vidéo et GIF, à partir de la vraie application.
// Aucune dépendance : Node 22, Google Chrome et ffmpeg.
//
//   cbom-scan --serve examples --port 8765          (dans un autre terminal)
//   node scripts/media/record.mjs scenes.json       (scenes.json : scripts/media/terminal.py)
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const UI = process.env.CBOM_UI || "http://127.0.0.1:8765/";
const scenes = JSON.parse(readFileSync(process.argv[2], "utf8"));
const work = mkdtempSync(join(tmpdir(), "cbom-media-"));
const frames = [];
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

const chrome = spawn(CHROME, ["--headless=new", "--remote-debugging-port=9333", "--hide-scrollbars",
  `--user-data-dir=${join(work, "profile")}`, "--no-first-run", "about:blank"], { stdio: "ignore" });

async function connect() {
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      const targets = await (await fetch("http://127.0.0.1:9333/json")).json();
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

async function frame(seconds) {
  const { data } = await send("Page.captureScreenshot", { format: "png" });
  const file = join(work, `f${String(frames.length).padStart(5, "0")}.png`);
  writeFileSync(file, Buffer.from(data, "base64"));
  frames.push({ file, seconds });
}

async function still(name) {
  const { data } = await send("Page.captureScreenshot", { format: "jpeg", quality: 88 });
  writeFileSync(join(ROOT, "docs/captures", name), Buffer.from(data, "base64"));
}

const page = (body) => `<!doctype html><meta charset="utf-8"><style>
  html,body{margin:0;height:100%;background:#0d1117;color:#c9d1d9;font-family:-apple-system,Segoe UI,sans-serif}
  .card{height:100%;display:flex;flex-direction:column;justify-content:center;align-items:center;text-align:center}
  h1{font-size:62px;margin:0 0 18px;color:#f0f6fc} p{font-size:26px;margin:6px 0;color:#8b949e}
  .bar{height:38px;background:#161b22;display:flex;align-items:center;gap:8px;padding:0 16px;border-bottom:1px solid #30363d}
  .dot{width:12px;height:12px;border-radius:6px} .title{margin-left:12px;color:#8b949e;font-size:13px}
  #screen{height:calc(100% - 39px);overflow:hidden;padding:14px 22px;box-sizing:border-box;
    font:14px/1.34 Menlo,Consolas,monospace;white-space:pre}
  #screen div{min-height:1.34em} .prompt{color:#3fb950;font-weight:700}
</style>${body}`;

const show = async (html) => {
  await send("Page.navigate", { url: "about:blank" });
  await sleep(150);
  await evaluate(`document.open(); document.write(${JSON.stringify(page(html))}); document.close();`);
  await sleep(150);
};

async function card(title, lines, seconds) {
  await show(`<div class="card"><h1>${title}</h1>${lines.map((l) => `<p>${l}</p>`).join("")}</div>`);
  await frame(seconds);
}

async function terminal(name, capture) {
  const scene = scenes[name];
  await show(`<div class="bar"><span class="dot" style="background:#ff5f57"></span>
    <span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840"></span>
    <span class="title">terminal</span></div><div id="screen"><div><span class="prompt">$ </span><span id="cmd"></span></div></div>`);
  for (let i = 1; i <= scene.command.length; i += 3) {
    await evaluate(`document.getElementById("cmd").textContent = ${JSON.stringify(scene.command.slice(0, i + 2))}`);
    await frame(0.08);
  }
  await frame(0.8);
  const screen = `document.getElementById("screen")`;
  for (let i = 0; i < scene.lines.length; i += 4) {
    const chunk = scene.lines.slice(i, i + 4).map((l) => `<div>${l}</div>`).join("");
    await evaluate(`${screen}.insertAdjacentHTML("beforeend", ${JSON.stringify(chunk)}); ${screen}.scrollTop = 1e6`);
    await frame(i < 8 ? 0.5 : 0.28);
  }
  await frame(4);
  await still(capture);
}

async function scroll(from, to, steps, seconds = 0.12) {
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    const eased = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
    await evaluate(`window.scrollTo(0, ${from + (to - from) * eased})`);
    await frame(seconds);
  }
}

const top = (selector) => evaluate(`(() => { const e = document.querySelector(${JSON.stringify(selector)});
  return e ? Math.max(0, e.getBoundingClientRect().top + window.scrollY - 24) : 0 })()`);
const click = (label) => evaluate(`[...document.querySelectorAll("button")]
  .find((b) => b.textContent.trim() === ${JSON.stringify(label)}).click()`);

async function web() {
  await send("Page.navigate", { url: UI });
  await sleep(1200);
  await frame(2);
  for (let i = 2; i <= "vulnerable".length; i += 2) {
    await evaluate(`(() => { const t = document.getElementById("path"); t.value = ${JSON.stringify("vulnerable".slice(0, i))};
      t.dispatchEvent(new Event("input", { bubbles: true })) })()`);
    await frame(0.15);
  }
  await frame(0.8);
  await click("Analyser");
  await sleep(2500);
  await frame(1);
  const summary = await top("#summary");
  await scroll(0, summary, 12);
  await frame(3);
  await still("interface-scores.jpg");
  const results = await top("#results");
  await scroll(summary, results, 12);
  await frame(3);
  await still("interface-alertes.jpg");
  const tabs = await top("#tabs");
  await scroll(results, tabs, 10);
  for (const [label, capture] of [["Pull Request GitHub", "commentaire-pr.jpg"], ["Fichier cbom.json", "cbom-json.jpg"]]) {
    await click(label);
    await sleep(500);
    await evaluate(`window.scrollTo(0, ${await top("#tabs")})`);
    await frame(3);
    await still(capture);
  }
}

mkdirSync(join(ROOT, "docs/captures"), { recursive: true });
mkdirSync(join(ROOT, "docs/media"), { recursive: true });
try {
  await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  await card("cbom-scan", ["Inventaire cryptographique et préparation post-quantique",
    "Où est la cryptographie, qu'est-ce qui est faible, et cette PR ajoute-t-elle un problème ?"], 3.5);
  await card("1. Lire le code", ["Un projet vulnérable, sans rien exécuter"], 2);
  await terminal("statique", "terminal-lecture.jpg");
  await card("2. Exécuter les tests", ["Dans un conteneur sans réseau,", "pour voir ce que la lecture ne voit pas"], 2.5);
  await terminal("execution", "terminal-execution.jpg");
  await card("3. L'interface locale", ["Rien ne quitte la machine"], 2);
  await web();
  await card("cbom-scan", ["github.com/aziz3r/cbom-scan"], 3);

  const list = frames.map((f) => `file '${f.file}'\nduration ${f.seconds}`).join("\n")
    + `\nfile '${frames.at(-1).file}'\n`;
  writeFileSync(join(work, "frames.txt"), list);
  const ffmpeg = (...args) => {
    const done = spawnSync("ffmpeg", ["-y", "-loglevel", "error", ...args], { stdio: "inherit" });
    if (done.status !== 0) throw new Error("ffmpeg a échoué");
  };
  const input = ["-f", "concat", "-safe", "0", "-i", join(work, "frames.txt")];
  ffmpeg(...input, "-vf", "fps=15,format=yuv420p", "-c:v", "libx264", "-crf", "24", "-movflags", "+faststart",
    join(ROOT, "docs/media/demo.mp4"));
  ffmpeg("-i", join(ROOT, "docs/media/demo.mp4"), "-vf",
    "setpts=0.6*PTS,fps=6,scale=860:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96[p];[b][p]paletteuse=dither=bayer:bayer_scale=4",
    join(ROOT, "docs/media/demo.gif"));
  console.log(`${frames.length} images, ${frames.reduce((s, f) => s + f.seconds, 0).toFixed(0)} s`);
} finally {
  socket.close();
  chrome.kill();
  await sleep(500);
  rmSync(work, { recursive: true, force: true });
}

// Crochets Node injectés par `cbom-trace` (NODE_OPTIONS=--require).
// N'enregistre que l'algorithme, ses paramètres et la ligne appelante.
// Un crochet ne lève jamais d'erreur et ne modifie pas le résultat observé.
"use strict";

const output = process.env.CBOM_TRACE_FILE;
if (output) {
  const fs = require("node:fs");
  const path = require("node:path");
  const crypto = require("node:crypto");
  const tls = require("node:tls");
  const root = fs.realpathSync(process.env.CBOM_TRACE_ROOT || process.cwd()) + path.sep;
  const seen = new Set();

  const location = () => {
    for (const line of String(new Error().stack).split("\n").slice(1)) {
      const match = line.match(/\(?((?:file:\/\/)?\/[^():]+):(\d+):\d+\)?$/);
      if (!match) continue;
      let file = match[1];
      if (file.startsWith("file://")) file = decodeURIComponent(file.slice(7));
      if (file === __filename || !file.startsWith(root) || file.includes(`${path.sep}node_modules${path.sep}`)) continue;
      return [file.slice(root.length).split(path.sep).join("/"), Number(match[2])];
    }
    return null;
  };

  const record = (api, algorithm, details = {}) => {
    try {
      const where = location();
      if (!where) return;
      const event = { language: "JavaScript", api, algorithm: String(algorithm), path: where[0], line: where[1] };
      for (const [key, value] of Object.entries(details)) if (value !== undefined && value !== null) event[key] = value;
      const text = JSON.stringify(event);
      if (!seen.has(text)) {
        seen.add(text);
        fs.appendFileSync(output, text + "\n");
      }
    } catch { /* l'observation ne doit jamais casser le programme observé */ }
  };

  const wrap = (owner, name, observe) => {
    const original = owner && owner[name];
    if (typeof original !== "function") return;
    const wrapper = function (...args) {
      const result = original.apply(this, args);
      try { observe(args); } catch { /* ignoré */ }
      return result;
    };
    Object.defineProperties(wrapper, Object.getOwnPropertyDescriptors(original));
    try { owner[name] = wrapper; } catch { /* propriété non modifiable */ }
  };

  wrap(crypto, "createHash", (a) => record("crypto.createHash", a[0]));
  wrap(crypto, "hash", (a) => record("crypto.hash", a[0]));
  wrap(crypto, "createHmac", (a) => record("crypto.createHmac", "HMAC", { hash: a[0] }));
  for (const name of ["createCipheriv", "createDecipheriv", "createCipher", "createDecipher"]) {
    wrap(crypto, name, (a) => record(`crypto.${name}`, "cipher", { cipher: a[0] }));
  }
  for (const name of ["generateKeyPair", "generateKeyPairSync"]) {
    wrap(crypto, name, (a) => record(`crypto.${name}`, a[0], {
      key_size: a[1] && (a[1].modulusLength || a[1].primeLength), curve: a[1] && a[1].namedCurve }));
  }
  for (const name of ["pbkdf2", "pbkdf2Sync"]) {
    wrap(crypto, name, (a) => record(`crypto.${name}`, "PBKDF2", { iterations: a[2], hash: a[4] }));
  }
  wrap(crypto, "createDiffieHellman", (a) => record("crypto.createDiffieHellman", "DH",
    { key_size: typeof a[0] === "number" ? a[0] : undefined }));
  wrap(crypto, "createECDH", (a) => record("crypto.createECDH", "ECDH", { curve: a[0] }));
  for (const name of ["createSign", "createVerify"]) wrap(crypto, name, (a) => record(`crypto.${name}`, a[0], { usage: "signature" }));

  const subtle = crypto.webcrypto && Object.getPrototypeOf(crypto.webcrypto.subtle);
  const named = (value) => (typeof value === "string" ? value : value && value.name);
  wrap(subtle, "digest", (a) => record("subtle.digest", named(a[0])));
  wrap(subtle, "generateKey", (a) => record("subtle.generateKey", named(a[0]), {
    key_size: a[0] && (a[0].modulusLength || a[0].length), curve: a[0] && a[0].namedCurve }));

  const observeTls = (args) => {
    const options = args.find((a) => a && typeof a === "object") || {};
    if (options.rejectUnauthorized === false || process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") {
      record("tls.connect", "TLS-unverified");
    }
    if (["TLSv1", "TLSv1.1"].includes(options.minVersion)) record("tls.connect", options.minVersion);
  };
  wrap(tls, "connect", observeTls);

  // Met aussi à jour les liaisons `import { createHash } from "node:crypto"`.
  require("node:module").syncBuiltinESMExports();
}

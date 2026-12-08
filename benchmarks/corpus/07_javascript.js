const crypto = require("crypto");
const { createHash: digest, generateKeyPairSync } = require("node:crypto");
import jwt from "jsonwebtoken";
import CryptoJS from "crypto-js";

crypto.createHash("md5"); // expect: MD5
digest("sha1"); // expect: SHA-1
crypto.createHmac("sha256", k); // expect: HMAC-SHA-256
crypto.createCipheriv("aes-128-cbc", k, iv); // expect: AES
crypto.createCipheriv("des-ecb", k, null); // expect: DES
generateKeyPairSync("rsa", { modulusLength: 2048 }); // expect: RSA
generateKeyPairSync("ed25519"); // expect: Ed25519
crypto.pbkdf2Sync(pw, salt, 310000, 32, "sha256"); // expect: PBKDF2
crypto.subtle.digest("SHA-512", data); // expect: SHA-512
jwt.sign(payload, key, { algorithm: "ES256" }); // expect: ECDSA
CryptoJS.SHA256(data); // expect: SHA-256
new Agent({ rejectUnauthorized: false }); // expect: TLS-unverified

// crypto.createHash("md5") dans un commentaire
const help = "createHash('md5') et des-ecb dans une chaîne";
function createHash(name) { return name; }
createHash("md5");

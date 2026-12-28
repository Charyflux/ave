"use strict";
const { randomBytes, scrypt, createCipheriv, createDecipheriv } = require("node:crypto");
const { promisify } = require("node:util");
const derive = promisify(scrypt);
const MAGIC = Buffer.from("AVEVAULT1");
const LIMIT = 16 * 1024 * 1024;
const SALT = 16, NONCE = 12, TAG = 16;
function passwordOK(password) {
  return typeof password === "string" && password.length >= 12 && Buffer.byteLength(password) <= 1024;
}
async function keyFor(password, salt) {
  if (!passwordOK(password)) throw Error("Use uma palavra-passe de 12 a 1024 bytes.");
  return derive(password, salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}
async function seal(data, password) {
  if (!Buffer.isBuffer(data) || data.length > LIMIT) throw Error("Ficheiro deve ter até 16 MiB.");
  const salt = randomBytes(SALT), iv = randomBytes(NONCE);
  const header = Buffer.concat([MAGIC, salt, iv]);
  const key = await keyFor(password, salt);
  try {
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(header);
    const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
    return Buffer.concat([header, cipher.getAuthTag(), encrypted]);
  } finally { key.fill(0); }
}
async function unseal(data, password) {
  const start = MAGIC.length + SALT + NONCE;
  if (!Buffer.isBuffer(data) || data.length < start + TAG || data.length > LIMIT + start + TAG ||
      !data.subarray(0, MAGIC.length).equals(MAGIC)) throw Error("Formato de cofre inválido.");
  const key = await keyFor(password, data.subarray(MAGIC.length, MAGIC.length + SALT));
  try {
    const cipher = createDecipheriv("aes-256-gcm", key, data.subarray(MAGIC.length + SALT, start));
    cipher.setAAD(data.subarray(0, start));
    cipher.setAuthTag(data.subarray(start, start + TAG));
    return Buffer.concat([cipher.update(data.subarray(start + TAG)), cipher.final()]);
  } catch { throw Error("Palavra-passe incorreta ou ficheiro alterado."); }
  finally { key.fill(0); }
}
module.exports = { seal, unseal, passwordOK, LIMIT };

import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import tls from "node:tls";

function runOpenSSL(args) {
  return new Promise((resolve, reject) => {
    const child = execFile("openssl", args, (err, stdout, stderr) => {
      resolve({ err, stdout: String(stdout), stderr: String(stderr) });
    });
    child.stdin?.end();
  });
}

test("Node.js 24 TLS server negotiates X25519MLKEM768 with OpenSSL, keeps classical fallback, and rejects static kRSA", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cryptodoom-node-tls-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  try {
    // Use an RSA-2048 cert so static non-PFS kRSA would actually succeed unless ciphers restrict TLS 1.2 to ECDHE!
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=localhost",
      ],
      { stdio: "ignore" },
    );

    const srv = tls.createServer(
      {
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath),
        minVersion: "TLSv1.2",
        ciphers:
          "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:" +
          "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:" +
          "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
      },
      (sock) => sock.end(),
    );

    await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const { port } = srv.address();

    try {
      // 1. Default OpenSSL client (no forced -groups) negotiates X25519MLKEM768 automatically.
      const pq = await runOpenSSL(["s_client", "-connect", `127.0.0.1:${port}`, "-tls1_3", "-brief"]);
      assert.match(pq.stderr + pq.stdout, /Negotiated TLS1\.3 group:\s*X25519MLKEM768/);

      // 2. Classical TLS 1.3 fallback succeeds.
      const cl13 = await runOpenSSL([
        "s_client",
        "-connect",
        `127.0.0.1:${port}`,
        "-tls1_3",
        "-groups",
        "X25519:prime256v1:secp384r1",
        "-brief",
      ]);
      assert.match(cl13.stderr + cl13.stdout, /CONNECTION ESTABLISHED/);
      assert.match(cl13.stderr + cl13.stdout, /Negotiated TLS1\.3 group:\s*X25519|Peer Temp Key:\s*X25519/);

      // 3. Classical TLS 1.2 fallback negotiates ECDHE.
      const cl12 = await runOpenSSL(["s_client", "-connect", `127.0.0.1:${port}`, "-tls1_2", "-brief"]);
      assert.match(cl12.stderr + cl12.stdout, /Protocol version:\s*TLSv1\.2/);
      assert.match(cl12.stderr + cl12.stdout, /Ciphersuite:\s*ECDHE-/);

      // 4. Negative check: static non-PFS kRSA on TLS 1.2 MUST be rejected!
      const krsa = await runOpenSSL(["s_client", "-connect", `127.0.0.1:${port}`, "-tls1_2", "-cipher", "kRSA", "-brief"]);
      assert.ok(krsa.err, "expected static non-PFS kRSA handshake to fail");
      assert.doesNotMatch(krsa.stderr + krsa.stdout, /CONNECTION ESTABLISHED/);
    } finally {
      await new Promise((resolve) => srv.close(resolve));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Node.js 24 ML-KEM-768 implicit rejection + AES-256-GCM authentication", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-kem-768");
  const { ciphertext, sharedKey } = crypto.encapsulate(publicKey);
  assert.equal(ciphertext.length, 1088);
  assert.equal(sharedKey.length, 32);

  const recovered = crypto.decapsulate(privateKey, ciphertext);
  assert.equal(recovered.equals(sharedKey), true);

  // FIPS 203 implicit rejection: 1-bit flip returns pseudorandom key without throwing.
  const badCt = Buffer.from(ciphertext);
  badCt[0] ^= 0x01;
  const badKey = crypto.decapsulate(privateKey, badCt);
  assert.equal(badKey.length, 32);
  assert.equal(badKey.equals(sharedKey), false);

  // AES-256-GCM rejects the implicit-rejection key.
  const aeadGood = Buffer.from(crypto.hkdfSync("sha256", sharedKey, Buffer.alloc(0), Buffer.from("cryptodoom-v1"), 32));
  const aeadBad = Buffer.from(crypto.hkdfSync("sha256", badKey, Buffer.alloc(0), Buffer.from("cryptodoom-v1"), 32));
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", aeadGood, iv);
  cipher.setAAD(Buffer.from("v1:mlkem768"));
  const enc = Buffer.concat([cipher.update(Buffer.from("secret")), cipher.final()]);
  const tag = cipher.getAuthTag();

  const decipher = crypto.createDecipheriv("aes-256-gcm", aeadBad, iv);
  decipher.setAAD(Buffer.from("v1:mlkem768"));
  decipher.setAuthTag(tag);
  assert.throws(() => {
    Buffer.concat([decipher.update(enc), decipher.final()]);
  });
});

test("Node.js 24 ML-DSA-65 signs, verifies across OpenSSL CLI, and rejects all 5 malformed signature cases", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const msg = Buffer.from("cryptodoom-node-mldsa65-interop");
  const sig = crypto.sign(null, msg, privateKey);
  assert.equal(sig.length, 3309);
  assert.equal(crypto.verify(null, msg, publicKey, sig), true);

  // Negative 5-point verification gate:
  assert.equal(crypto.verify(null, msg, publicKey, Buffer.alloc(0)), false);
  assert.equal(crypto.verify(null, msg, publicKey, sig.subarray(0, sig.length - 1)), false);
  assert.equal(crypto.verify(null, msg, publicKey, Buffer.concat([sig, Buffer.from([0])])), false);
  const badSig = Buffer.from(sig);
  badSig[5] ^= 0x01;
  assert.equal(crypto.verify(null, msg, publicKey, badSig), false);
  const badMsg = Buffer.from(msg);
  badMsg[0] ^= 0x01;
  assert.equal(crypto.verify(null, badMsg, publicKey, sig), false);

  // Cross-implementation check: export PEM public key and verify signature via OpenSSL CLI!
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cryptodoom-mldsa-"));
  try {
    const pubPath = path.join(dir, "pub.pem");
    const msgPath = path.join(dir, "msg.bin");
    const sigPath = path.join(dir, "msg.sig");
    fs.writeFileSync(pubPath, publicKey.export({ type: "spki", format: "pem" }));
    fs.writeFileSync(msgPath, msg);
    fs.writeFileSync(sigPath, sig);
    const out = execFileSync(
      "openssl",
      ["pkeyutl", "-verify", "-pubin", "-inkey", pubPath, "-rawin", "-in", msgPath, "-sigfile", sigPath],
      { encoding: "utf8" },
    );
    assert.match(out, /Signature Verified Successfully/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

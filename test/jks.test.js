"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { spawnSync } = require("node:child_process");

if (!globalThis.crypto) {
  Object.defineProperty(globalThis, "crypto", { value: crypto.webcrypto });
}
if (!globalThis.window) {
  Object.defineProperty(globalThis, "window", { value: globalThis });
}

const forge = require("../vendor/forge.min.js");
const Jks = require("../jks.js");

// The vendored artifact is the browser UMD bundle. Under Node's test runner,
// provide its random source explicitly for synthetic certificate generation.
forge.random.getBytesSync = function (count) {
  return crypto.randomBytes(count).toString("binary");
};
forge.random.getBytes = function (count, callback) {
  const bytes = forge.random.getBytesSync(count);
  if (callback) {
    queueMicrotask(() => callback(null, bytes));
    return undefined;
  }
  return bytes;
};

let certificates;

function certificateDer(commonName, serialNumber, keyPair) {
  const certificate = forge.pki.createCertificate();
  certificate.publicKey = keyPair.publicKey;
  certificate.serialNumber = serialNumber;
  certificate.validity.notBefore = new Date("2024-01-01T00:00:00.000Z");
  certificate.validity.notAfter = new Date("2034-01-01T00:00:00.000Z");
  const attributes = [
    { name: "commonName", value: commonName },
    { name: "organizationName", value: "Synthetic Test Fixtures" }
  ];
  certificate.setSubject(attributes);
  certificate.setIssuer(attributes);
  certificate.setExtensions([
    { name: "basicConstraints", cA: true },
    { name: "keyUsage", keyCertSign: true, digitalSignature: true },
    { name: "subjectKeyIdentifier" }
  ]);
  certificate.sign(keyPair.privateKey, forge.md.sha256.create());
  return new Uint8Array(forge.util.binary.raw.decode(
    forge.asn1.toDer(forge.pki.certificateToAsn1(certificate)).getBytes()
  ));
}

function containsSequence(haystack, needle) {
  for (let offset = 0; offset <= haystack.length - needle.length; offset++) {
    let matches = true;
    for (let index = 0; index < needle.length; index++) {
      if (haystack[offset + index] !== needle[index]) {
        matches = false;
        break;
      }
    }
    if (matches) return true;
  }
  return false;
}

test.before(() => {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  certificates = {
    alpha: certificateDer("alpha.example.test", "01", keyPair),
    beta: certificateDer("beta.example.test", "02", keyPair),
    gamma: certificateDer("gamma.example.test", "03", keyPair)
  };
});

test("Java modified UTF-8 handles NUL, BMP, supplementary, and lone surrogate code units", () => {
  const input = "A\u0000\u007F\u0080\u07FF\u0800\uD83D\uDE00\uD800";
  const expected = new Uint8Array([
    0x41,
    0xC0, 0x80,
    0x7F,
    0xC2, 0x80,
    0xDF, 0xBF,
    0xE0, 0xA0, 0x80,
    0xED, 0xA0, 0xBD,
    0xED, 0xB8, 0x80,
    0xED, 0xA0, 0x80
  ]);

  assert.deepEqual(Jks.encodeModifiedUtf8(input), expected);
  assert.equal(Jks.decodeModifiedUtf8(expected), input);
  assert.throws(
    () => Jks.decodeModifiedUtf8(new Uint8Array([0xF0, 0x90, 0x80, 0x80])),
    /Unsupported Java modified UTF-8/
  );
});

test("deterministic output sorts aliases, resolves collisions, and deduplicates by SHA-256", async () => {
  const candidates = [
    { alias: "z-duplicate", certificate: certificates.alpha, sourceId: "source-z" },
    { alias: "same", certificate: certificates.beta, sourceId: "source-beta" },
    { alias: "a-duplicate", certificate: certificates.alpha, sourceId: "source-a" },
    { alias: "same", certificate: certificates.gamma, sourceId: "source-gamma" }
  ];

  const first = await Jks.createTruststore(candidates, "changeit");
  const second = await Jks.createTruststore(candidates.slice().reverse(), "changeit");

  assert.deepEqual(first.bytes, second.bytes);
  assert.equal(first.duplicatesRemoved, 1);
  assert.deepEqual(
    first.entries.map((entry) => entry.alias),
    ["a-duplicate", "same", "same-2"]
  );

  const view = new DataView(first.bytes.buffer, first.bytes.byteOffset, first.bytes.byteLength);
  assert.equal(view.getUint32(0), 0xFEEDFEED);
  assert.equal(view.getUint32(4), 2);
  assert.equal(view.getUint32(8), 3);
});

test("output contains only tag 2 certificate records and no private-key bytes", async () => {
  const privateKeySentinel = new TextEncoder().encode(
    "PRIVATE-KEY-BYTES-MUST-NEVER-APPEAR-IN-TRUSTSTORE"
  );
  const output = await Jks.createTruststore([{
    alias: "leaf-pinning",
    certificate: certificates.alpha,
    privateKey: privateKeySentinel
  }], "changeit");
  const parsed = await Jks.parse(output.bytes, {
    password: "changeit",
    verifyIntegrity: true
  });

  assert.equal(parsed.version, 2);
  assert.equal(parsed.integrityVerified, true);
  assert.equal(parsed.entries.length, 1);
  assert.equal(parsed.entries[0].tag, Jks.constants.trustedCertTag);
  assert.equal(parsed.entries[0].type, "TrustedCertEntry");
  assert.equal(parsed.entries[0].timestamp.high, 0);
  assert.equal(parsed.entries[0].timestamp.low, 0);
  assert.equal(parsed.entries[0].certificates[0].type, "X.509");
  assert.deepEqual(parsed.entries[0].certificates[0].der, certificates.alpha);
  assert.equal(containsSequence(output.bytes, privateKeySentinel), false);
});

test("JKS integrity verification rejects wrong passwords and body tampering", async () => {
  const output = await Jks.createTruststore([
    { alias: "integrity", certificate: certificates.alpha }
  ], "correct-password");
  const parsed = await Jks.parse(output.bytes, { password: "correct-password" });

  assert.equal(parsed.integrityVerified, true);

  await assert.rejects(
    Jks.parse(output.bytes, { password: "wrong-password" }),
    /integrity check failed/
  );

  const tampered = output.bytes.slice();
  tampered[tampered.length - 21] ^= 0x01;
  await assert.rejects(
    Jks.parse(tampered, { password: "correct-password", verifyIntegrity: true }),
    /integrity check failed/
  );
});

test("modified UTF-8 aliases round-trip through a JKS", async () => {
  const alias = "null-\u0000-emoji-\uD83D\uDE00";
  const output = await Jks.createTruststore([
    { alias, certificate: certificates.alpha }
  ], "changeit");
  const parsed = await Jks.parse(output.bytes, {
    password: "changeit",
    verifyIntegrity: true
  });

  assert.equal(parsed.entries[0].alias, alias);
});

test("canonical and Azure CLI-wrapped base64 decode to identical original bytes", () => {
  const input = crypto.randomBytes(4097);
  const artifacts = Jks.createBase64Artifacts(input);
  const projection = Jks.projectAzureCliBase64Size(input.length);

  assert.equal(artifacts.canonicalSize, projection.base64Characters);
  assert.equal(artifacts.azureCliWrappedSize, projection.projectedBytes);
  assert.match(artifacts.azureCliWrapped, /\n$/);
  assert.ok(
    artifacts.azureCliWrapped.trimEnd().split("\n").every((line) => line.length <= 76)
  );
  assert.deepEqual(Buffer.from(artifacts.canonical, "base64"), input);
  assert.deepEqual(Buffer.from(artifacts.azureCliWrapped, "base64"), input);
});

test("Azure CLI line-wrapped base64 projection and 25 KiB boundaries are deterministic", async () => {
  assert.deepEqual(Jks.projectAzureCliBase64Size(57), {
    base64Characters: 76,
    lineBreaks: 1,
    projectedBytes: 77
  });
  assert.deepEqual(Jks.projectAzureCliBase64Size(58), {
    base64Characters: 80,
    lineBreaks: 2,
    projectedBytes: 82
  });

  const nearLimit = await Jks.describeTruststore(new Uint8Array(16 * 1024));
  assert.equal(nearLimit.nearRawLimit, true);

  const blocked = await Jks.describeTruststore(new Uint8Array(19 * 1024));
  assert.equal(blocked.encodedSizeBlocked, true);

  const limit = Jks.constants.secretLimitBytes;
  const maximumRaw = Jks.maxRawSizeForSecretLimit(limit - 1);
  const allowed = await Jks.describeTruststore(new Uint8Array(maximumRaw));
  const atOrAboveCeiling = await Jks.describeTruststore(
    new Uint8Array(maximumRaw + 1)
  );

  assert.ok(allowed.projectedEncodedSize < limit);
  assert.equal(allowed.encodedSizeBlocked, false);
  assert.ok(atOrAboveCeiling.projectedEncodedSize >= limit);
  assert.equal(atOrAboveCeiling.encodedSizeBlocked, true);
  assert.equal(allowed.maxRawSize, maximumRaw);
  assert.ok(maximumRaw / 1024 > 18 && maximumRaw / 1024 < 19);
});

test("Java keytool accepts the generated Sun JKS v2 truststore when available", async (t) => {
  const probe = spawnSync("keytool", ["-J-version"], { encoding: "utf8" });
  if (probe.error && probe.error.code === "ENOENT") {
    t.skip("keytool is not installed");
    return;
  }
  assert.equal(probe.status, 0, probe.stderr || probe.stdout);

  const output = await Jks.createTruststore([
    { alias: "zeta", certificate: certificates.beta },
    { alias: "alpha", certificate: certificates.alpha }
  ], "changeit");
  const tempDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "azure-cert-utility-"));
  const keystorePath = path.join(tempDirectory, "truststore.jks");

  try {
    fs.writeFileSync(keystorePath, output.bytes);
    const listed = spawnSync("keytool", [
      "-J-Duser.language=en",
      "-J-Duser.country=US",
      "-list",
      "-v",
      "-keystore", keystorePath,
      "-storetype", "JKS",
      "-storepass", "changeit"
    ], { encoding: "utf8" });

    assert.equal(listed.status, 0, listed.stderr || listed.stdout);
    const listing = listed.stdout + listed.stderr;
    assert.match(listing, /Your keystore contains 2 entries/);
    assert.match(listing, /Alias name: alpha/);
    assert.match(listing, /Alias name: zeta/);
    assert.doesNotMatch(listing, /PrivateKeyEntry/);
    assert.match(listing, /trustedCertEntry/i);
  } finally {
    fs.rmSync(tempDirectory, { recursive: true, force: true });
  }
});

test("JKS parser reads keytool private chains and modified UTF-8 aliases when available", async (t) => {
  const probe = spawnSync("keytool", ["-J-version"], { encoding: "utf8" });
  if (probe.error && probe.error.code === "ENOENT") {
    t.skip("keytool is not installed");
    return;
  }
  assert.equal(probe.status, 0, probe.stderr || probe.stdout);

  const alias = "café-\uD83D\uDE00";
  const tempDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "azure-cert-source-"));
  const certificatePath = path.join(tempDirectory, "synthetic.der");
  const keystorePath = path.join(tempDirectory, "source.jks");

  try {
    const generated = spawnSync("keytool", [
      "-J-Duser.language=en",
      "-J-Duser.country=US",
      "-genkeypair",
      "-noprompt",
      "-alias", alias,
      "-keyalg", "RSA",
      "-keysize", "1024",
      "-sigalg", "SHA256withRSA",
      "-dname", "CN=synthetic-private.example.test,O=Synthetic Test Fixtures",
      "-validity", "3650",
      "-keystore", keystorePath,
      "-storetype", "JKS",
      "-storepass", "changeit",
      "-keypass", "changeit"
    ], { encoding: "utf8" });
    assert.equal(generated.status, 0, generated.stderr || generated.stdout);

    fs.writeFileSync(certificatePath, certificates.alpha);
    const imported = spawnSync("keytool", [
      "-J-Duser.language=en",
      "-J-Duser.country=US",
      "-importcert",
      "-noprompt",
      "-alias", "trusted-source",
      "-file", certificatePath,
      "-keystore", keystorePath,
      "-storetype", "JKS",
      "-storepass", "changeit"
    ], { encoding: "utf8" });

    assert.equal(imported.status, 0, imported.stderr || imported.stdout);
    const parsed = await Jks.parse(fs.readFileSync(keystorePath), {
      password: "changeit"
    });
    assert.equal(parsed.integrityVerified, true);
    assert.equal(parsed.entries.length, 2);

    const privateEntry = parsed.entries.find((entry) => entry.alias === alias);
    assert.ok(privateEntry);
    assert.equal(privateEntry.type, "PrivateKeyEntry");
    assert.ok(privateEntry.encryptedKey.length > 0);
    assert.ok(privateEntry.certificates.length >= 1);

    const trustedEntry = parsed.entries.find((entry) => entry.alias === "trusted-source");
    assert.ok(trustedEntry);
    assert.equal(trustedEntry.type, "TrustedCertEntry");
    assert.equal(trustedEntry.certificates.length, 1);
  } finally {
    fs.rmSync(tempDirectory, { recursive: true, force: true });
  }
});

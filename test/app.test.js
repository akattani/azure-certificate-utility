"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");

if (!globalThis.crypto) {
  Object.defineProperty(globalThis, "crypto", { value: crypto.webcrypto });
}
if (!globalThis.window) {
  Object.defineProperty(globalThis, "window", { value: globalThis });
}

const elements = new Map();

function classList() {
  return {
    add() {},
    remove() {},
    toggle() {}
  };
}

function element(id) {
  if (!elements.has(id)) {
    elements.set(id, {
      id,
      value: id === "dest-filename" ? "output.pfx" : "",
      files: [],
      classList: classList(),
      addEventListener() {},
      appendChild() {},
      querySelectorAll() { return []; },
      setAttribute() {},
      textContent: "",
      innerHTML: ""
    });
  }
  return elements.get(id);
}

globalThis.document = {
  body: {
    appendChild() {},
    removeChild() {}
  },
  getElementById: element,
  querySelector(selector) {
    if (selector === 'input[name="utility-mode"]:checked') {
      return { value: "pfx" };
    }
    return null;
  },
  querySelectorAll() {
    return [];
  },
  createDocumentFragment() {
    return { appendChild() {} };
  },
  createElement() {
    return element("created-" + elements.size);
  }
};

const forge = require("../vendor/forge.min.js");
globalThis.forge = forge;
const Jks = require("../jks.js");
globalThis.Jks = Jks;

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

const app = require("../app.js");

function createCertificate(commonName, keyPair, issuerCertificate, issuerPrivateKey, isCa) {
  const certificate = forge.pki.createCertificate();
  certificate.publicKey = keyPair.publicKey;
  certificate.serialNumber = crypto.randomBytes(8).toString("hex");
  certificate.validity.notBefore = new Date("2024-01-01T00:00:00.000Z");
  certificate.validity.notAfter = new Date("2034-01-01T00:00:00.000Z");
  const subject = [
    { name: "commonName", value: commonName },
    { name: "organizationName", value: "Synthetic Test Fixtures" }
  ];
  certificate.setSubject(subject);
  certificate.setIssuer(
    issuerCertificate ? issuerCertificate.subject.attributes : subject
  );
  certificate.setExtensions([
    { name: "basicConstraints", cA: isCa },
    {
      name: "keyUsage",
      digitalSignature: true,
      keyCertSign: isCa
    },
    { name: "subjectKeyIdentifier" }
  ]);
  certificate.sign(
    issuerPrivateKey || keyPair.privateKey,
    forge.md.sha256.create()
  );
  return certificate;
}

function certificateDer(certificate) {
  return new Uint8Array(forge.util.binary.raw.decode(
    forge.asn1.toDer(forge.pki.certificateToAsn1(certificate)).getBytes()
  ));
}

function pkcs12Bytes(privateKey, certificates, password, options) {
  const p12 = forge.pkcs12.toPkcs12Asn1(
    privateKey,
    certificates,
    password,
    options
  );
  return new Uint8Array(forge.util.binary.raw.decode(
    forge.asn1.toDer(p12).getBytes()
  ));
}

test("format sniffing distinguishes JKS, PKCS12, and unsupported bytes", () => {
  assert.equal(app.detectFormat(new Uint8Array([0xFE, 0xED, 0xFE, 0xED])), "jks");
  assert.equal(app.detectFormat(new Uint8Array([0x30, 0x82, 0x01, 0x00])), "p12");
  assert.equal(app.detectFormat(new Uint8Array([0x01, 0x02, 0x03, 0x04])), "unknown");
});

test("synthetic PKCS12 parsing preserves the friendly-name alias", () => {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const certificate = createCertificate(
    "identity.example.test",
    keyPair,
    null,
    null,
    false
  );
  const p12 = forge.pkcs12.toPkcs12Asn1(
    keyPair.privateKey,
    [certificate],
    "source-password",
    {
      algorithm: "3des",
      friendlyName: "fixture-alias",
      generateLocalKeyId: true
    }
  );
  const bytes = new Uint8Array(forge.util.binary.raw.decode(
    forge.asn1.toDer(p12).getBytes()
  ));

  const parsed = app.parseP12(bytes, "source-password");

  assert.ok(parsed.entries["fixture-alias"]);
  assert.equal(parsed.entries["fixture-alias"].type, "PrivateKeyEntry");
  assert.equal(parsed.entries["fixture-alias"].certsDer.length, 1);
});

test("truststore preparation rejects PKCS12 files containing private keys", async () => {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const certificate = createCertificate(
    "mislabelled-keystore.example.test",
    keyPair,
    null,
    null,
    false
  );
  const bytes = pkcs12Bytes(
    keyPair.privateKey,
    [certificate],
    "source-password",
    {
      algorithm: "3des",
      friendlyName: "fixture-alias",
      generateLocalKeyId: true
    }
  );

  await assert.rejects(
    app.prepareExistingTruststore(bytes, "source-password"),
    /Private key material is not allowed.*Certificate \/ PFX tab/
  );
});

test("cert-only PKCS12 content is normalized to a certificate-only JKS", async () => {
  const firstKeyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const secondKeyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const firstCertificate = createCertificate(
    "first-trusted.example.test",
    firstKeyPair,
    null,
    null,
    true
  );
  const secondCertificate = createCertificate(
    "second-trusted.example.test",
    secondKeyPair,
    null,
    null,
    true
  );
  const sourceBytes = pkcs12Bytes(
    null,
    [firstCertificate, secondCertificate],
    "source-password",
    {
      algorithm: "3des",
      friendlyName: "trusted-certificates"
    }
  );

  const prepared = await app.prepareExistingTruststore(
    sourceBytes,
    "source-password"
  );
  const decoded = new Uint8Array(Buffer.from(
    prepared.canonicalBase64,
    "base64"
  ));

  assert.equal(prepared.inputFormat, "p12");
  assert.equal(prepared.normalized, true);
  assert.deepEqual(prepared.originalBytes, sourceBytes);
  assert.deepEqual(decoded, prepared.truststoreBytes);
  assert.notDeepEqual(prepared.truststoreBytes, sourceBytes);
  assert.equal(app.detectFormat(prepared.truststoreBytes), "jks");
  assert.ok(prepared.parsed.entries.length >= 1);
  assert.ok(prepared.parsed.entries.every(
    (entry) => entry.type === "TrustedCertEntry"
  ));
  const verified = await Jks.parse(prepared.truststoreBytes, {
    password: "source-password",
    verifyIntegrity: true
  });
  assert.equal(verified.integrityVerified, true);
});

test("PKCS12 truststore normalization rejects wrong passwords", async () => {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const certificate = createCertificate(
    "password-protected.example.test",
    keyPair,
    null,
    null,
    true
  );
  const sourceBytes = pkcs12Bytes(
    null,
    [certificate],
    "correct-password",
    { friendlyName: "trusted-certificate" }
  );

  await assert.rejects(
    app.prepareExistingTruststore(sourceBytes, "wrong-password"),
    /Wrong password for the PKCS12 truststore/
  );
});

test("truststore preparation rejects unknown binary content", async () => {
  await assert.rejects(
    app.prepareExistingTruststore(
      new Uint8Array([0x01, 0x02, 0x03, 0x04]),
      "password"
    ),
    /neither a binary JKS nor PKCS12 data/
  );
});

test("cert-only JKS preparation preserves every original byte and base64 round-trips", async () => {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const certificate = createCertificate(
    "trusted.example.test",
    keyPair,
    null,
    null,
    true
  );
  const original = await Jks.createTruststore([{
    alias: "trusted-root",
    certificate: certificateDer(certificate)
  }], "existing-password");

  const prepared = await app.prepareExistingTruststore(
    original.bytes,
    "existing-password"
  );

  assert.deepEqual(prepared.originalBytes, original.bytes);
  assert.deepEqual(prepared.truststoreBytes, original.bytes);
  assert.equal(prepared.inputFormat, "jks");
  assert.equal(prepared.normalized, false);
  assert.deepEqual(
    new Uint8Array(Buffer.from(prepared.canonicalBase64, "base64")),
    original.bytes
  );
  assert.deepEqual(
    new Uint8Array(Buffer.from(
      prepared.azureCliWrappedBase64.replace(/\s/g, ""),
      "base64"
    )),
    original.bytes
  );
  assert.equal(prepared.parsed.entries.length, 1);
  assert.equal(prepared.parsed.entries[0].type, "TrustedCertEntry");
});

test("JKS-only preparation rejects wrong passwords and tampering", async () => {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const certificate = createCertificate(
    "integrity.example.test",
    keyPair,
    null,
    null,
    true
  );
  const original = await Jks.createTruststore([{
    alias: "integrity",
    certificate: certificateDer(certificate)
  }], "correct-password");

  await assert.rejects(
    app.prepareExistingTruststore(original.bytes, "wrong-password"),
    /integrity check failed/
  );

  const tampered = original.bytes.slice();
  tampered[tampered.length - 21] ^= 0x01;
  await assert.rejects(
    app.prepareExistingTruststore(tampered, "correct-password"),
    /integrity check failed/
  );
});

test("certificate-only validation rejects empty and private-key JKS entries", () => {
  assert.throws(
    () => app.validateCertificateOnlyJks({ entries: [] }),
    /at least one trusted certificate/
  );
  assert.throws(
    () => app.validateCertificateOnlyJks({
      entries: [{
        alias: "client-identity",
        type: "PrivateKeyEntry",
        certificates: [{ der: new Uint8Array([1]) }]
      }]
    }),
    /PrivateKeyEntry is not allowed.*Sanitize the JKS elsewhere/
  );
});

test("AKV field helpers enforce names and stable file-based outputs", () => {
  assert.deepEqual(app.validateSecretName("orders-sap-truststore"), {
    valid: true,
    message: "Valid Azure Key Vault secret name."
  });
  assert.equal(app.validateSecretName("orders.jks").valid, false);
  assert.equal(app.validateSecretName("orders_secret").valid, false);
  assert.equal(app.validateSecretName("").valid, false);
  assert.equal(app.base64DownloadName("orders.jks"), "orders.b64");
  assert.equal(
    app.buildCliCommand(),
    "az keyvault secret set --vault-name <vault> --name <secret> " +
      "--file <file.jks> --encoding base64 " +
      "--content-type application/x-java-keystore"
  );
});

test("secret-name suggestion prefers trusted certificate CN with filename fallback", () => {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const certificate = createCertificate(
    "Orders SAP PROD",
    keyPair,
    null,
    null,
    true
  );
  const parsed = {
    entries: [{
      type: "TrustedCertEntry",
      certificates: [{ der: certificateDer(certificate) }]
    }]
  };
  assert.equal(app.firstTrustedCommonName(parsed), "Orders SAP PROD");
  assert.equal(
    app.deriveSuggestedSecretName(parsed, "fallback-file.jks"),
    "orders-sap-prod-truststore"
  );

  const invalidParsed = {
    entries: [{
      type: "TrustedCertEntry",
      certificates: [{ der: new Uint8Array([0x01, 0x02, 0x03]) }]
    }]
  };
  assert.equal(app.firstTrustedCommonName(invalidParsed), "");
  assert.equal(
    app.deriveSuggestedSecretName(invalidParsed, "my.orders.store.jks"),
    "my-orders-store-truststore"
  );
});

test("copy-feedback helpers apply and reset copied button state", () => {
  const classes = new Set();
  const button = {
    textContent: "Copy value",
    dataset: {},
    classList: {
      add(name) { classes.add(name); },
      remove(name) { classes.delete(name); }
    }
  };
  app.setCopyButtonCopied(button);
  assert.equal(button.textContent, "Copied");
  assert.equal(button.dataset.originalLabel, "Copy value");
  assert.equal(classes.has("copied"), true);

  app.resetCopyButtonState(button);
  assert.equal(button.textContent, "Copy value");
  assert.equal(classes.has("copied"), false);
});

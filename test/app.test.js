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
globalThis.Jks = require("../jks.js");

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

test("truststore candidates default trusted entries and leaf pinning only", () => {
  const rootKeyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const root = createCertificate(
    "root.example.test",
    rootKeyPair,
    null,
    null,
    true
  );
  const leafKeyPair = forge.pki.rsa.generateKeyPair({ bits: 1024, workers: 0 });
  const leaf = createCertificate(
    "leaf.example.test",
    leafKeyPair,
    root,
    rootKeyPair.privateKey,
    false
  );
  const rootDer = certificateDer(root);
  const leafDer = certificateDer(leaf);
  const candidates = app.buildTruststoreCandidates({
    "trusted-root": {
      type: "TrustedCertEntry",
      certsDer: [rootDer]
    },
    identity: {
      type: "PrivateKeyEntry",
      certsDer: [leafDer, rootDer]
    }
  });

  const trusted = candidates.find((candidate) => candidate.role === "trusted");
  const leafCandidate = candidates.find((candidate) => candidate.role === "leaf");
  const rootCandidate = candidates.find((candidate) => candidate.role === "root");

  assert.equal(trusted.requestedAlias, "trusted-root");
  assert.equal(trusted.defaultSelected, true);
  assert.equal(leafCandidate.requestedAlias, "identity-leaf");
  assert.equal(leafCandidate.defaultSelected, true);
  assert.match(leafCandidate.label, /leaf pinning/);
  assert.equal(rootCandidate.requestedAlias, "identity-root-1");
  assert.equal(rootCandidate.defaultSelected, false);
  assert.match(rootCandidate.label, /opt-in trust anchor/);
});

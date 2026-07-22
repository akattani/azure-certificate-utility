"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const projectRoot = path.resolve(__dirname, "..");

function readProjectFile(relativePath) {
  return fs.readFileSync(path.join(projectRoot, relativePath), "utf8");
}

test("static browser entrypoint uses cache-busted local assets and a restrictive CSP", () => {
  const html = readProjectFile("index.html");

  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'self'/);
  assert.match(html, /style-src 'self'/);
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /href="style\.css\?v=[^"]+"/);
  assert.match(html, /<script src="vendor\/forge\.min\.js\?v=1\.3\.1" defer><\/script>/);
  assert.match(html, /<script src="jks\.js\?v=[^"]+" defer><\/script>/);
  assert.match(html, /<script src="app\.js\?v=[^"]+" defer><\/script>/);
  assert.doesNotMatch(html, /<script[^>]+src=["']https?:/i);
  assert.match(html, /All processing happens locally in your browser\. No data is uploaded\./);

  const versions = [
    html.match(/href="style\.css\?v=([^"]+)"/)[1],
    html.match(/src="jks\.js\?v=([^"]+)"/)[1],
    html.match(/src="app\.js\?v=([^"]+)"/)[1]
  ];
  assert.equal(new Set(versions).size, 1);
});

test("ARIA tabs contain truly separate converter and JKS-only forms", () => {
  const html = readProjectFile("index.html");
  const pfxPanel = html.slice(
    html.indexOf('id="pfx-panel"'),
    html.indexOf('id="truststore-panel"')
  );
  const trustPanel = html.slice(html.indexOf('id="truststore-panel"'));

  assert.match(html, /role="tablist"/);
  assert.match(html, /id="pfx-tab"[\s\S]*role="tab"[\s\S]*aria-controls="pfx-panel"/);
  assert.match(html, /id="truststore-tab"[\s\S]*role="tab"[\s\S]*aria-controls="truststore-panel"/);
  assert.match(html, /JKS → AKV Secret Base64/);
  assert.match(pfxPanel, /<form id="convert-form">/);
  assert.match(pfxPanel, /accept="\.jks,\.keystore,\.p12,\.pfx"/);
  assert.match(pfxPanel, /id="dest-filename"/);
  assert.match(pfxPanel, /id="dest-pass"/);
  assert.match(trustPanel, /<form id="truststore-form">/);
  assert.match(trustPanel, /id="trust-jks-file" accept="\.jks"/);
  assert.match(trustPanel, /id="trust-jks-pass"/);
  assert.doesNotMatch(trustPanel, /id="dest-filename"|id="dest-pass"/);
  assert.doesNotMatch(trustPanel, /\.p12|\.pfx|\.pem|\.cer|\.crt/i);
});

test("Store in Azure Key Vault panel matches simplified portal-only flow", () => {
  const html = readProjectFile("index.html");

  assert.match(html, /Store in Azure Key Vault/);
  assert.doesNotMatch(html, /Azure Key Vault secret-value limit: 25 KiB/);
  assert.match(html, /id="trust-details"/);
  assert.match(html, /Show verification details/);
  assert.match(html, /Upload options[\s\S]*<code>Manual<\/code>/);
  assert.match(html, /Suggested from certificate CN \(editable\)/);
  assert.match(html, /Use 1–127 letters,[\s\S]*digits, or hyphens only—no extension or dots/);
  assert.match(html, /Secret value[\s\S]*generated base64 of the verified or normalized JKS/);
  assert.match(html, /application\/x-java-keystore/);
  assert.match(html, /Enabled[\s\S]*<code>Yes<\/code>/);
  assert.match(html, /file-encoding[\s\S]*base64/);
  assert.match(html, /Activation \/ expiration[\s\S]*Optional/);
  assert.match(html, /Do not paste the JKS password as the secret value/);
  assert.match(html, /truststoreFilePassword/);
  assert.match(html, /encoded secret value must remain below 25 KiB/);
  assert.doesNotMatch(html, /Method 2/i);
  assert.doesNotMatch(html, /Azure CLI \(native JKS only\)/);
  assert.doesNotMatch(html, /id="rotation-title"/);
  assert.match(html, /id="copy-secret-name"/);
  assert.match(html, /id="copy-content-type"/);
  assert.match(html, /id="copy-tag-key"/);
  assert.match(html, /id="copy-tag-value"/);
  assert.match(html, /id="copy-base64"/);
  assert.doesNotMatch(html, /id="copy-cli"/);
});

test("vendored node-forge matches the 1.3.1 browser bundle", () => {
  const bundle = fs.readFileSync(path.join(projectRoot, "vendor", "forge.min.js"));
  const fingerprint = crypto.createHash("sha256").update(bundle).digest("hex");

  assert.equal(
    fingerprint,
    "dc67fd132427ad96c9666c844b39565413c40ddb1f2d063c53512fbf6d387dfd"
  );
});

test("README reflects concise portal-only truststore flow", () => {
  const readme = readProjectFile("README.md");

  assert.match(readme, /Upload options.*Manual/);
  assert.match(readme, /Content type.*application\/x-java-keystore/);
  assert.match(readme, /Enabled.*Yes/);
  assert.match(readme, /file-encoding.*base64/);
  assert.match(readme, /suggested from the first certificate CN \(editable\)/i);
  assert.match(readme, /per-button copy\s+confirmation/i);
  assert.doesNotMatch(readme, /az keyvault secret set --vault-name/i);
  assert.doesNotMatch(readme, /same secret name/i);
  assert.doesNotMatch(readme, /LATEST/);
});

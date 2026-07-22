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

test("Store in Azure Key Vault panel matches Portal, CLI, and rotation requirements", () => {
  const html = readProjectFile("index.html");

  assert.match(html, /Store in Azure Key Vault/);
  assert.match(html, /Upload options[\s\S]*<code>Manual<\/code>/);
  assert.match(html, /&lt;app&gt;-&lt;system&gt;-truststore/);
  assert.match(html, /Use 1–127 letters, digits, or hyphens only—no extension or dots/);
  assert.match(html, /Secret value[\s\S]*generated base64 of the verified or normalized JKS/);
  assert.match(html, /application\/x-java-keystore/);
  assert.match(html, /Enabled[\s\S]*<code>Yes<\/code>/);
  assert.match(html, /file-encoding[\s\S]*base64/);
  assert.match(html, /Activation \/ expiration[\s\S]*Optional/);
  assert.match(html, /Do not paste the JKS password as the secret value/);
  assert.match(html, /truststoreFilePassword/);
  assert.match(html, /encoded secret value must remain below 25 KiB/);
  assert.match(html, /same secret name/);
  assert.match(html, /LATEST/);
  assert.match(html, /Restart or redeploy the same Mule app artifact/);
  assert.match(html, /No code or configuration change is required/);
  assert.match(html, /not live hot reload/);
  assert.match(html, /adds the <code>file-encoding=base64<\/code> tag[\s\S]*automatically/);
  assert.match(html, /Portal users must add that tag manually/);
  assert.match(html, /id="copy-secret-name"/);
  assert.match(html, /id="copy-content-type"/);
  assert.match(html, /id="copy-tag-key"/);
  assert.match(html, /id="copy-tag-value"/);
  assert.match(html, /id="copy-base64"/);
  assert.match(html, /id="copy-cli"/);
});

test("vendored node-forge matches the 1.3.1 browser bundle", () => {
  const bundle = fs.readFileSync(path.join(projectRoot, "vendor", "forge.min.js"));
  const fingerprint = crypto.createHash("sha256").update(bundle).digest("hex");

  assert.equal(
    fingerprint,
    "dc67fd132427ad96c9666c844b39565413c40ddb1f2d063c53512fbf6d387dfd"
  );
});

test("README contains exact AKV field values and the safe CLI command", () => {
  const readme = readProjectFile("README.md");
  const command =
    "az keyvault secret set --vault-name <vault> --name <secret> " +
    "--file <file.jks> --encoding base64 " +
    "--content-type application/x-java-keystore";

  assert.match(readme, new RegExp(command.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(readme, /Upload options.*Manual/);
  assert.match(readme, /Content type.*application\/x-java-keystore/);
  assert.match(readme, /Enabled.*Yes/);
  assert.match(readme, /file-encoding.*base64/);
  assert.match(readme, /same secret name/i);
  assert.match(readme, /LATEST/);
  assert.match(readme, /No code or configuration change/);
  assert.match(readme, /no live hot reload/i);
});

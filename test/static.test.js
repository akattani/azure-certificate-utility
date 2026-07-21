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

test("static browser entrypoint uses local assets and a restrictive CSP", () => {
  const html = readProjectFile("index.html");

  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'self'/);
  assert.match(html, /style-src 'self'/);
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /<script src="vendor\/forge\.min\.js" defer><\/script>/);
  assert.match(html, /<script src="jks\.js" defer><\/script>/);
  assert.match(html, /<script src="app\.js" defer><\/script>/);
  assert.doesNotMatch(html, /<script[^>]+src=["']https?:/i);
  assert.match(html, /All processing happens locally in your browser\. No data is uploaded\./);
});

test("vendored node-forge matches the 1.3.1 browser bundle", () => {
  const bundle = fs.readFileSync(path.join(projectRoot, "vendor", "forge.min.js"));
  const fingerprint = crypto.createHash("sha256").update(bundle).digest("hex");

  assert.equal(
    fingerprint,
    "dc67fd132427ad96c9666c844b39565413c40ddb1f2d063c53512fbf6d387dfd"
  );
});

test("README contains the complete Azure CLI upload command", () => {
  const readme = readProjectFile("README.md");
  const command =
    "az keyvault secret set --vault-name <vault> --name <secret> " +
    "--file truststore.jks --encoding base64 " +
    "--content-type application/x-java-keystore";

  assert.match(readme, new RegExp(command.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
});

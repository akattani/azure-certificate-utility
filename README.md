# Azure Certificate Utility

Browser-based tool that converts a Java KeyStore (`.jks`) or a PKCS#12 file (`.p12` / `.pfx`) to PKCS#12 (`.pfx`) — the format Azure Key Vault, App Service, Application Gateway, and API Management accept for certificate uploads.

Runs **entirely in the browser** — the keystore never leaves your machine.

**Live URL:** https://akattani.github.io/azure-certificate-utility/

## Features

- Accepts `.jks`, `.keystore`, `.p12`, and `.pfx` inputs (format auto-detected).
- Lists entries automatically; pick which ones to include, then convert.
- Produces a single multi-entry `.pfx` and auto-assembles certificate chains.
- Shows per-entry details: subject, issuer, validity, fingerprint, and key type/size.

## Usage

1. Pick a `.jks`, `.p12`, or `.pfx` file.
2. Enter the source password and a destination PFX password.
3. Click **Convert & Download**.

## Run locally

Double-click `index.html`, or serve the folder with any static file server (e.g. VS Code "Live Server").

## Security

- Files are read into browser memory only — no upload, no `fetch`.
- Passwords are never transmitted or logged.

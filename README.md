# Azure Certificate Utility

Browser-based tool that converts a Java KeyStore (`.jks`) **or an existing PKCS#12 file (`.p12` / `.pfx`)** to PKCS#12 (`.pfx`) — the format Azure Key Vault, App Service, Application Gateway, and API Management accept for certificate uploads.

Runs **entirely in the browser**. The keystore never leaves your machine.

## Features

- Accepts `.jks`, `.keystore`, `.p12`, and `.pfx` inputs (auto-detected from the first byte; extension is just convention)
- Pick a file and the entries are listed automatically — for JKS no password is needed to inspect; for P12 / PFX the source password is required (the bag tree is encrypted)
- Tick the entries you want to include (all selected by default), then convert
- Produces a **single multi-entry `.pfx`** containing every selected entry — both `PrivateKeyEntry` (key + chain) and `TrustedCertEntry` (cert-only) bags
- **Auto-assembles certificate chains** by walking issuer → subject across every alias in the source, so leaf-only `PrivateKeyEntry` aliases pick up their intermediate / root from separate `TrustedCertEntry` aliases
- Each entry keeps its **original alias** as the PKCS#12 `friendlyName`, and a unique `localKeyId` (SHA-1 of the leaf cert DER) pairs each key with its leaf cert inside the PFX
- Per-entry result cards show subject, issuer, validity, SHA-256 fingerprint, key type/size, and the assembled chain
- Show / hide toggle on password fields
- Quick-select buttons: **Select all**, **Select none**, **Keys only**

## How it works

1. **Pick a `.jks`, `.p12`, or `.pfx` file.** The format is sniffed from the first byte. JKS is parsed in-browser via a built-in Sun JavaKeyStore parser; P12 / PFX is parsed via `forge.pkcs12.pkcs12FromAsn1` (which also verifies the MAC).
2. **Enter the source password and the destination PFX password.** The source password decrypts JKS `PrivateKeyEntry` bags (Sun Key Protector / PBE-SHA1) or unlocks the entire P12 / PFX bag tree.
3. **Click Convert & Download.** A single PFX is built and downloaded:
   - One `PKCS8ShroudedKeyBag` per private key, individually PBE-3DES protected with the destination password.
   - One `CertBag` per certificate (leaf + chain certs + standalone trusted certs).
   - HMAC-SHA1 MAC over the AuthenticatedSafe, keyed via PKCS#12 PBE.
4. **Verify the output:**
   ```bash
   keytool -list -v -keystore output.pfx -storetype PKCS12 -storepass <pfx-password>
   ```

## Equivalent keytool command (per alias)

For a single alias, the in-browser conversion is equivalent to:

```bash
keytool -importkeystore \
  -srckeystore <keystore.jks> -srcstoretype JKS -srcstorepass <jks-password> \
  -destkeystore <output.pfx>  -deststoretype PKCS12 -deststorepass <pfx-password> \
  -srcalias <alias> -destalias <alias>
```

For a multi-entry JKS, the equivalent of "one PFX containing every alias" is to repeat `-importkeystore` from `output.pfx` itself for each remaining alias — the utility does this in one shot.

## Files

```
azure-certificate-utility/
├── index.html
├── style.css
├── app.js
└── README.md
```

## Tech

- HTML / CSS / vanilla JavaScript — no build step
- [`node-forge`](https://www.npmjs.com/package/node-forge) (loaded via jsDelivr CDN) — X.509 parsing, RSA/EC key reconstruction, PKCS#12 ASN.1 primitives
- Inline JKS parser implementing the Sun JavaKeyStore format (no external JKS dependency)
- Inline multi-key PKCS#12 builder (RFC 7292) — built on top of forge's ASN.1 primitives so a single PFX can hold multiple `PrivateKeyEntry` plus `TrustedCertEntry` bags (forge's high-level helper supports only one key bag per PFX)

## Run locally

Double-click `index.html`, or serve the folder with any static file server (e.g. VS Code "Live Server" extension).

## Deploy to GitHub Pages

1. Push this folder to a GitHub repo.
2. **Settings → Pages → Source:** `Deploy from a branch`, branch `main`, folder `/ (root)`.
3. Visit `https://<user-or-org>.github.io/<repo-name>/`.

## Security

- The `.jks` is read into browser memory only — no `fetch` / upload.
- Passwords are never transmitted or logged.
- Verify in **DevTools → Network**: zero requests are made during conversion.

## Notes & limitations

- Supports standard JKS (Sun JCA format) plus standard PKCS#12 (`.p12` / `.pfx`). JCEKS / BKS variants are not supported.
- For P12 / PFX inputs the source password is required up front (unlike JKS, where alias listing works without it). Bags inside the file are encrypted, and forge has to decrypt them to enumerate aliases.
- Converting P12 → PFX is a re-encode (read with the source password, re-emit with the destination password). The output is functionally equivalent but **not byte-identical** to the input — that's expected.
- Orphaned keys in a P12 (a private key with no matching certificate) are skipped with a `console.warn`; the rest of the conversion proceeds.
- Each `PrivateKeyEntry` is decrypted with the JKS **store password**; per-alias passwords (rare in practice) are not supported in the UI yet — if a key fails to decrypt, the conversion fails for that alias only.
- Private keys in the output PFX are protected with **PBE-3DES** (`pbeWithSHAAnd3-KeyTripleDES-CBC`) for broad compatibility. To switch to AES, change `{ algorithm: "3des" }` to `{ algorithm: "aes256" }` inside `makeBag` (the key-bag branch) in `app.js`.
- Certificates in the output PFX are stored unencrypted inside a `data` ContentInfo (matching what `keytool -importkeystore -deststoretype PKCS12` emits); the keys are individually shrouded.
- Most Azure services (App Service certs, App Gateway, API Management) expect exactly one identity per PFX. A multi-entry PFX produced by this utility is standards-compliant and tools like `keytool`, `openssl`, and Windows certmgr handle it correctly, but a given Azure resource will typically only consume the first key entry. For Azure deployments, consider exporting a single alias at a time.

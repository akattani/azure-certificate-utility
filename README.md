# Azure Certificate Utility

Browser-based tool that converts a Java KeyStore (`.jks`) **or an existing PKCS#12 file (`.p12` / `.pfx`)** to PKCS#12 (`.pfx`) — the format Azure Key Vault, App Service, Application Gateway, and API Management accept for certificate uploads.

Runs **entirely in the browser**. The keystore never leaves your machine.

**Live demo:** https://akattani.github.io/azure-certificate-utility/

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

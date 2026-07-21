# Azure Certificate Utility

A static browser utility with two distinct modes:

- **PFX / Certificate Converter** converts JKS, P12, or PFX input to a multi-entry PFX while preserving the existing key-and-chain behavior.
- **Truststore for AKV Secret** converts JKS, P12, or PFX input to a true certificate-only Sun JKS v2 truststore suitable for storage as an Azure Key Vault secret.

All processing happens locally in the browser. There is no upload and no build step.

**Live demo (latest truststore release):**
[https://akattani.github.io/azure-certificate-utility/?v=1038342](https://akattani.github.io/azure-certificate-utility/?v=1038342)

The version query prevents an older cached GitHub Pages copy from opening. If
the page was already open, use a hard refresh (`Cmd+Shift+R` on macOS).

## Truststore for AKV Secret

The truststore workflow never writes private-key bytes:

1. Choose **Truststore for AKV Secret**.
2. Select a `.jks`, `.keystore`, `.p12`, or `.pfx` source and enter its password.
3. Review the certificate-level selections:
   - Every `TrustedCertEntry` certificate is selected by default.
   - For every `PrivateKeyEntry`, only the leaf certificate is selected by default and is clearly labeled **leaf pinning**.
   - Each additional chain member is exposed as an explicit, opt-in
     **intermediate** or **root** trust-anchor row.
4. Enter the destination password and download the JKS.

Leaf pinning trusts that exact leaf certificate. A leaf rotation therefore requires rebuilding and replacing the truststore.

The destination password **must exactly equal the connector `truststoreFilePassword`**.

### Deterministic JKS output

`jks.js` is a standalone browser-compatible JKS module. It writes:

- Magic `0xFEEDFEED`
- Version `2`
- Tag `2` (`TrustedCertEntry`) records only
- Aliases sorted by Java/UTF-16 string order
- Timestamp int64 value `0`
- Certificate type `X.509`
- Original certificate DER bytes
- Integrity trailer `SHA-1(UTF-16BE(password) + "Mighty Aphrodite" + body)`

Aliases use deterministic role suffixes (`-leaf`, `-intermediate-1`, `-root-2`, and so on). Alias collisions use deterministic numeric suffixes. Selected certificates are deduplicated by SHA-256 before writing; when the same certificate is selected under more than one alias, the lexicographically smallest requested alias wins.

The same selected certificate bytes, requested aliases, and password produce byte-identical output.

### Size checks

After generation, the UI reports:

- SHA-256 of the raw JKS bytes
- Final entry count
- Raw JKS size
- Projected Azure CLI base64 secret-value size

The projection matches Python `base64.encodebytes`, which Azure CLI uses for `--encoding base64`: 76 base64 characters per line plus an LF line break. The UI warns at 16 KiB raw and blocks the download when the projected encoded value reaches or exceeds 25 KiB.

Upload the downloaded file with:

```bash
az keyvault secret set --vault-name <vault> --name <secret> --file truststore.jks --encoding base64 --content-type application/x-java-keystore
```

Verify the generated truststore locally:

```bash
keytool -list -v -keystore truststore.jks -storetype JKS -storepass '<truststoreFilePassword>'
```

## PFX / Certificate Converter

The original converter behavior remains available as the default mode:

- Auto-detects JKS versus PKCS#12 bytes.
- Lists source aliases; key entries remain selected by default.
- Converts selected `PrivateKeyEntry` values to encrypted key bags with their assembled chains.
- Converts selected `TrustedCertEntry` values to certificate bags.
- Preserves source aliases as PKCS#12 `friendlyName` values.
- Uses SHA-1 of each leaf DER as its `localKeyId`.
- Builds one PFX with HMAC-SHA1 integrity and PBE-3DES-protected private-key bags.

Verify converter output with:

```bash
keytool -list -v -keystore output.pfx -storetype PKCS12 -storepass '<pfx-password>'
```

## Input validation and security

- JKS parsing supports Java modified UTF-8, including NUL and UTF-16 surrogate code units.
- Every JKS export verifies its integrity trailer against the supplied source password before output is written.
- P12/PFX parsing verifies the PKCS#12 MAC through node-forge.
- node-forge `1.3.1` is vendored at `vendor/forge.min.js`; the app makes no CDN request.
- A restrictive Content Security Policy allows only local scripts and styles and disables network connections.
- Passwords and certificate material remain in browser memory and are not logged.

## Run locally

Serve the directory from localhost so Web Crypto is available in a secure context:

```bash
python3 -m http.server 8000
```

Then open `http://localhost:8000`.

Runtime remains plain HTML, CSS, and JavaScript with no build step.

## Tests

The tests use Node's built-in test runner and synthetic X.509 certificates. No development dependencies are installed.

```bash
npm test
```

Coverage includes format sniffing, synthetic PKCS#12 alias preservation, explicit
leaf/intermediate/root selection defaults, modified UTF-8, deterministic output,
SHA-256 deduplication and alias ordering, JKS integrity rejection,
certificate-only tag records, absence of private-key bytes, size projection,
and a Java `keytool` cross-check when `keytool` is installed.

## Limitations

- JCEKS, BKS, and other non-JKS keystore variants are not supported.
- P12/PFX source inspection requires its password because the bag tree must be decrypted.
- Truststore output contains certificates only and cannot be used as a client-identity keystore.
- Chain discovery follows issuer/subject distinguished names and stops at a self-signed root, a missing issuer, a loop, or 16 certificates.

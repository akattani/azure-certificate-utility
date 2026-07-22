# Azure Certificate Utility

A browser-only utility with two separate tabs:

- **Certificate / PFX Converter** keeps the original JKS/P12/PFX-to-PFX workflow.
- **JKS → AKV Secret Base64** verifies certificate-only trust material and
  normalizes PKCS12 content mislabeled with a `.jks` filename when needed.

All processing happens locally. Files, passwords, certificates, private keys, and
base64 values are never uploaded by this page.

**Live demo:** [https://akattani.github.io/azure-certificate-utility/](https://akattani.github.io/azure-certificate-utility/)

If a previous version is cached, use a hard refresh (`Cmd+Shift+R` on macOS).

## Tab 1: Certificate / PFX Converter

This tab preserves the original behavior:

- Accepts JKS, P12, and PFX input.
- Lists aliases and allows entry selection.
- Preserves private keys and assembles certificate chains.
- Produces a PFX protected with the selected destination password.
- Preserves aliases as PKCS#12 `friendlyName` values.

Verify the output with:

```bash
keytool -list -v -keystore output.pfx -storetype PKCS12 -storepass '<pfx-password>'
```

## Tab 2: JKS → AKV Secret Base64

This tab is intentionally narrow: it accepts a `.jks` filename and detects the
actual content from its bytes. Native JKS and PKCS12 are supported; PEM, CER,
CRT, unknown formats, and stores containing private keys are rejected.

### What it does

1. Detects native JKS (`FE ED FE ED`) or PKCS12/ASN.1 content from the bytes,
   independent of the `.jks` filename.
2. Verifies the entered password and the format's integrity protection.
3. Requires at least one trusted certificate and rejects every private-key bag
   or `PrivateKeyEntry`.
4. Preserves native certificate-only JKS bytes exactly.
5. Converts cert-only PKCS12 content to deterministic JKS using the same entered
   password, deduplicating identical certificates and resolving alias collisions.
6. Produces canonical base64 for the verified or normalized JKS.
7. Lets you copy the base64 or download a `.b64` file. Direct Azure CLI upload
   is available for verified native JKS input only.

The entered password must be configured in Mule as `truststoreFilePassword`.
For normalized PKCS12 input, that same password protects the generated JKS. Do
not store the password as the truststore secret value.

### Output and size checks

After verification, the page reports:

- SHA-256 of the JKS bytes that will be stored (original for native JKS,
  normalized for PKCS12 input).
- Number of trusted entries.
- Raw JKS size.
- Canonical base64 size.
- Azure CLI line-wrapped base64 size.
- Remaining capacity below the AKV limit.

Azure Key Vault limits a secret value to 25 KiB. Base64 expansion and line
wrapping leave approximately 18.5 KiB of practical raw JKS capacity. The page
warns at 90% of the encoded limit and blocks output at or above 25 KiB.

## Store in Azure Key Vault

### Azure Portal

On **Create a secret**, use:

- Upload options: `Manual`
- Name: `<app>-<system>-truststore`
- Secret value: the copied base64 of the entire JKS
- Content type: `application/x-java-keystore`
- Enabled: `Yes`
- Required tag: `file-encoding` = `base64`
- Activation / expiration: optional

Secret names support 1–127 letters, digits, or hyphens. Do not include `.jks`
or dots in the secret name.

Do not paste the JKS password as the secret value. Keep it in the connector or
runtime secure property named `truststoreFilePassword`.

### Azure CLI (native JKS only)

For a file confirmed by the utility as native JKS, the safer path is to let
Azure CLI read and base64-encode it:

```bash
az keyvault secret set --vault-name <vault> --name <secret> --file <file.jks> --encoding base64 --content-type application/x-java-keystore
```

Azure CLI performs the base64 encoding and adds the `file-encoding=base64` tag
automatically. Portal users must add that tag manually. Do not run this command
against a `.jks` file that the utility identified as PKCS12: use the generated
base64 with the Portal method so AKV receives the normalized JKS.

## Connector behavior

At Mule application initialization, the connector:

1. Retrieves the AKV Secret.
2. Validates the content type and `file-encoding=base64` tag.
3. Decodes the value back to the stored JKS (byte-identical to native JKS input,
   or the deterministic normalized JKS for PKCS12 input).
4. Verifies that it is a non-empty certificate-only JKS.
5. Writes it atomically to the configured local path.

For rotation, create a new version under the same secret name, keep the
connector in `LATEST` mode, and restart or redeploy the same Mule application
artifact. No code or configuration change is required. Rotation is not live hot
reload; there is no live hot reload.

## Security

- JKS integrity is verified before base64 is exposed.
- PKCS12 MAC integrity is verified before normalization.
- Private-key entries and key bags are rejected in the truststore tab, including
  orphan key bags with no matching certificate.
- P12/PFX MAC validation remains enabled in the certificate tab.
- node-forge `1.3.1` is vendored locally.
- Content Security Policy disables external scripts and network connections.
- Passwords and file contents remain in browser memory and are not logged.

## Run locally

```bash
python3 -m http.server 8000
```

Open `http://localhost:8000`.

## Tests

```bash
npm test
```

Coverage includes PFX regression behavior, JKS password/integrity validation,
cert-only PKCS12 normalization, private-key rejection, original-byte
preservation, base64 round trips, 25 KiB boundaries, ARIA tab separation, AKV
Portal fields, CLI instructions, CSP, and Java `keytool` interoperability.

## Limitations

- The truststore tab accepts `.jks` filenames only; their content may be native
  JKS or PKCS12.
- Inputs must contain trusted certificates only. Any private-key material is
  blocked and should use the Certificate / PFX workflow instead.
- Encoded values at or above 25 KiB cannot be stored in one AKV Secret.

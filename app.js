/*
 * Azure Certificate Utility.
 *
 * Tab 1 preserves the existing JKS / P12 / PFX -> PFX converter.
 * Tab 2 verifies certificate-only trust material. Native JKS bytes are
 * preserved; PKCS12 content uploaded with a .jks filename is normalized to
 * certificate-only JKS before Azure Key Vault base64 preparation.
 */
(function () {
  "use strict";

  var $ = function (id) { return document.getElementById(id); };
  var byId = {
    form: $("convert-form"), file: $("jks-file"),
    srcPass: $("src-pass"), destPass: $("dest-pass"),
    destFilename: $("dest-filename"), convertBtn: $("convert-btn"),
    result: $("result"), title: $("result-title"), msg: $("result-message"),
    certDetails: $("cert-details"), cards: $("entry-cards"),
    entriesSection: $("entries-section"), tbody: $("entries-tbody"),
    subtitle: $("entries-subtitle"), warning: $("entries-warning"),
    selToggle: $("select-toggle"),
    selAll: $("select-all"), selNone: $("select-none"), selKeys: $("select-keys"),
    convertBtnLabel: $("convert-btn-label"),
    pfxTab: $("pfx-tab"), truststoreTab: $("truststore-tab"),
    pfxPanel: $("pfx-panel"), truststorePanel: $("truststore-panel")
  };
  var trustById = {
    form: $("truststore-form"), file: $("trust-jks-file"),
    password: $("trust-jks-pass"), prepare: $("prepare-truststore"),
    result: $("trust-result"), title: $("trust-result-title"),
    message: $("trust-result-message"), details: $("trust-details"),
    metrics: $("trust-metrics"),
    entries: $("trust-entry-list"), artifacts: $("trust-artifacts"),
    copyBase64: $("copy-base64"), downloadBase64: $("download-base64"),
    toggleBase64: $("toggle-base64"), base64View: $("base64-view"),
    base64Output: $("base64-output"), actionStatus: $("trust-action-status"),
    secretName: $("secret-name"), secretNameStatus: $("secret-name-status"),
    copySecretName: $("copy-secret-name"),
    copyContentType: $("copy-content-type"),
    copyTagKey: $("copy-tag-key"), copyTagValue: $("copy-tag-value")
  };
  var parsedKs = null; // populated by inspectFile(), consumed by conversion
  var sourceBytes = null;
  var sourceFormat = null;
  var truststoreArtifact = null;
  var trustSecretNameTouched = false;

  var CLI_COMMAND =
    "az keyvault secret set --vault-name <vault> --name <secret> " +
    "--file <file.jks> --encoding base64 " +
    "--content-type application/x-java-keystore";

  // ---------------- Password show/hide ----------------
  function setPwToggle(btn, show) {
    var input = document.getElementById(btn.getAttribute("data-target"));
    if (input) input.type = show ? "text" : "password";
    btn.textContent = show ? "Hide" : "Show";
    btn.classList.toggle("active", show);
    btn.setAttribute("aria-label", (show ? "Hide" : "Show") + " password");
  }
  function resetToggles() {
    document.querySelectorAll(".toggle-pw").forEach(function (b) { setPwToggle(b, false); });
  }
  document.querySelectorAll(".toggle-pw").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = document.getElementById(btn.getAttribute("data-target"));
      setPwToggle(btn, !!input && input.type === "password");
    });
  });

  // ---------------- Generic helpers ----------------
  function showResult(kind, title, message) {
    byId.result.classList.remove("hidden", "success", "warning", "error");
    byId.result.classList.add(kind);
    byId.title.textContent = title;
    byId.msg.textContent = message || "";
    byId.certDetails.innerHTML = "";
    byId.cards.innerHTML = "";
  }
  function readFileAsArrayBuffer(file) {
    return new Promise(function (resolve, reject) {
      var r = new FileReader();
      r.onload  = function () { resolve(r.result); };
      r.onerror = function () { reject(new Error("Failed to read file")); };
      r.readAsArrayBuffer(file);
    });
  }
  // Uint8Array -> forge byte string (each char code = one byte).
  function u8s(uint8) { return forge.util.binary.raw.encode(uint8); }
  function bytesToHexColon(uint8) {
    return forge.util.bytesToHex(u8s(uint8)).toUpperCase().match(/.{2}/g).join(":");
  }
  async function sha256HexColon(uint8) {
    return bytesToHexColon(new Uint8Array(await crypto.subtle.digest("SHA-256", uint8)));
  }
  function formatDN(attrs) {
    if (!attrs || !attrs.length) return "(not set)";
    return attrs.map(function (a) { return (a.shortName || a.name || a.type) + "=" + a.value; }).join(", ");
  }
  function triggerDownload(filename, data, contentType) {
    var bytes = typeof data === "string"
      ? forge.util.binary.raw.decode(data)
      : new Uint8Array(data);
    var blob = new Blob([bytes], { type: contentType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
    return blob.size;
  }
  function triggerTextDownload(filename, text, contentType) {
    var blob = new Blob([String(text)], { type: contentType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
    return blob.size;
  }
  function buildCliCommand() {
    return CLI_COMMAND;
  }
  function base64DownloadName(filename) {
    var base = String(filename || "truststore.jks").replace(/\.jks$/i, "");
    return (base || "truststore") + ".b64";
  }
  async function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    var temporary = document.createElement("textarea");
    temporary.value = text;
    temporary.setAttribute("readonly", "");
    temporary.style.position = "fixed";
    temporary.style.opacity = "0";
    document.body.appendChild(temporary);
    temporary.select();
    var copied = document.execCommand && document.execCommand("copy");
    document.body.removeChild(temporary);
    if (!copied) throw new Error("Clipboard access is unavailable");
  }
  function setActionStatus(message, isError) {
    trustById.actionStatus.textContent = message || "";
    trustById.actionStatus.classList.toggle("error", !!isError);
  }
  function collapseTrustDetails() {
    if (trustById.details) trustById.details.open = false;
  }
  function setCopyButtonCopied(button) {
    if (!button) return;
    if (!button.dataset.originalLabel) {
      button.dataset.originalLabel = button.textContent;
    }
    if (button._copyTimer) clearTimeout(button._copyTimer);
    button.textContent = "Copied";
    button.classList.add("copied");
    button._copyTimer = setTimeout(function () {
      resetCopyButtonState(button);
    }, 1400);
  }
  function resetCopyButtonState(button) {
    if (!button) return;
    if (button._copyTimer) {
      clearTimeout(button._copyTimer);
      button._copyTimer = null;
    }
    if (button.dataset.originalLabel) {
      button.textContent = button.dataset.originalLabel;
    }
    button.classList.remove("copied");
  }
  function resetCopyButtonStates() {
    [
      trustById.copySecretName,
      trustById.copyContentType,
      trustById.copyTagKey,
      trustById.copyTagValue,
      trustById.copyBase64
    ].forEach(resetCopyButtonState);
  }
  function clearGeneratedTruststore() {
    truststoreArtifact = null;
    trustById.artifacts.classList.add("hidden");
    trustById.base64View.classList.add("hidden");
    trustById.base64Output.value = "";
    trustById.toggleBase64.textContent = "Show base64";
    trustById.toggleBase64.setAttribute("aria-expanded", "false");
    collapseTrustDetails();
    resetCopyButtonStates();
    setActionStatus("", false);
  }
  // SHA-1 of a Uint8Array, returned as a Uint8Array.
  function sha1Bytes(uint8) {
    var md = forge.md.sha1.create();
    md.update(u8s(uint8));
    return forge.util.binary.raw.decode(md.digest().getBytes());
  }

  // Adapt the standalone JKS module's array model to the converter's existing
  // alias-keyed model. Inspection may run without a password so aliases can be
  // shown, but every export verifies integrity with the supplied password.
  async function parseJks(uint8, password, verifyIntegrity) {
    var options = verifyIntegrity
      ? { password: password, verifyIntegrity: true }
      : {};
    var parsed = await Jks.parse(uint8, options);
    var entries = {};
    parsed.entries.forEach(function (entry) {
      if (entries[entry.alias]) {
        throw new Error('Duplicate JKS alias: "' + entry.alias + '"');
      }
      entries[entry.alias] = {
        type: entry.type,
        encryptedKey: entry.encryptedKey,
        certsDer: entry.certificates.map(function (certificate) {
          return certificate.der;
        })
      };
    });
    return {
      version: parsed.version,
      entries: entries,
      integrityVerified: parsed.integrityVerified
    };
  }

  // ---------------- PKCS#12 parser (.p12 / .pfx input) ----------------
  // forge.pkcs12.pkcs12FromAsn1 does the heavy lifting: it parses the PFX,
  // verifies the HMAC against the source password, and decrypts every bag.
  // We then group bags into the same { entries: { alias: {...} } } shape
  // parseJks returns. PrivateKeyEntry-equivalents have the forge private key
  // pre-attached as `_privateKey`, so convert() skips JKS key decryption.
  function parseP12(uint8, password) {
    var p12;
    try {
      p12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(forge.util.createBuffer(u8s(uint8))), true, password || "");
    } catch (e) {
      var msg = (e && e.message) || String(e);
      // Forge raises "PKCS#12 MAC could not be verified" for bad password.
      if (/MAC could not be verified|invalid password/i.test(msg)) {
        throw new Error("Wrong password for the P12 / PFX file");
      }
      throw new Error("Failed to parse P12 / PFX: " + msg);
    }

    // Flatten every bag in every SafeContents into a single list with attrs.
    function attr(bag, name) {
      var v = bag.attributes && bag.attributes[name];
      return v && v.length ? v[0] : null;
    }
    function lkidHex(bag) {
      var v = bag.attributes && bag.attributes.localKeyId;
      // forge stores localKeyId as an array of byte strings; first one wins.
      return (v && v[0]) ? forge.util.bytesToHex(v[0]) : null;
    }
    var keys = [], certs = []; // {bag, alias, lkid}
    p12.safeContents.forEach(function (sc) {
      sc.safeBags.forEach(function (bag) {
        var alias = attr(bag, "friendlyName");
        var lkid  = lkidHex(bag);
        if (bag.type === forge.pki.oids.pkcs8ShroudedKeyBag || bag.type === forge.pki.oids.keyBag) {
          if (bag.key) keys.push({ bag: bag, alias: alias, lkid: lkid });
        } else if (bag.type === forge.pki.oids.certBag) {
          if (bag.cert) certs.push({ bag: bag, alias: alias, lkid: lkid });
        }
      });
    });

    // Build one entry per key, attaching the matching cert + any chain certs
    // that share its localKeyId or friendlyName. Remaining certs become
    // standalone TrustedCertEntry-equivalents.
    var entries = {}, used = {}, anon = 0;
    function uniqueAlias(name) {
      var base = name || ("entry-" + (++anon));
      if (!entries[base]) return base;
      var n = 2;
      while (entries[base + "-" + n]) n++;
      return base + "-" + n;
    }
    function certDer(cert) { return forge.util.binary.raw.decode(forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes()); }

    keys.forEach(function (k, kIdx) {
      // Match: prefer same friendlyName, fall back to same localKeyId.
      var leafIdx = -1, chainIdxs = [];
      for (var i = 0; i < certs.length; i++) {
        if (used[i]) continue;
        var c = certs[i], match = (k.alias && c.alias === k.alias) || (k.lkid && c.lkid === k.lkid);
        if (!match) continue;
        if (leafIdx < 0) leafIdx = i; else chainIdxs.push(i);
      }
      if (leafIdx < 0) {
        // Orphan key (no matching cert). Skip with a console warning rather
        // than failing the whole conversion — output PFX needs key+leaf pairs.
        console.warn('P12 entry "' + (k.alias || ("#" + kIdx)) + '" has no matching certificate; skipping.');
        return;
      }
      used[leafIdx] = true; chainIdxs.forEach(function (i) { used[i] = true; });

      var leafBag = certs[leafIdx].bag, chainBags = chainIdxs.map(function (i) { return certs[i].bag; });
      var alias = uniqueAlias(k.alias || certs[leafIdx].alias);
      entries[alias] = {
        type: "PrivateKeyEntry",
        _privateKey: k.bag.key,
        _leafCert:   leafBag.cert,
        certsDer:    [certDer(leafBag.cert)].concat(chainBags.map(function (b) { return certDer(b.cert); }))
      };
    });

    certs.forEach(function (c, i) {
      if (used[i]) return;
      var alias = uniqueAlias(c.alias);
      entries[alias] = {
        type: "TrustedCertEntry",
        _leafCert: c.bag.cert,
        certsDer:  [certDer(c.bag.cert)]
      };
    });

    return { entries: entries };
  }

  // ---------------- Sun JKS key protector (PBE-SHA1) ----------------
  // EncryptedPrivateKeyInfo layout: SEQUENCE { AlgorithmIdentifier, OCTET STRING(salt(20) || ct || check(20)) }.
  // Keystream: repeated SHA1(passwd ‖ prev), prev starts as salt; XOR into ct.
  // Integrity: SHA1(passwd ‖ plain) MUST equal trailing 20-byte check digest.
  function decryptJksPrivateKey(encryptedBlob, password) {
    var asn1Node = forge.asn1.fromDer(forge.util.createBuffer(encryptedBlob));
    var enc = forge.util.binary.raw.decode(asn1Node.value[1].value);
    var salt = enc.subarray(0, 20);
    var encrLen = enc.length - 40, encrKey = enc.subarray(20, 20 + encrLen), check = enc.subarray(20 + encrLen);

    // UTF-16BE password (Sun's KeyProtector spec).
    var passBytes = new Uint8Array(password.length * 2);
    for (var p = 0, j = 0; p < password.length; p++) {
      var code = password.charCodeAt(p);
      passBytes[j++] = (code >> 8) & 0xff; passBytes[j++] = code & 0xff;
    }

    // Hash buffer reused per round; only the trailing 20 bytes change.
    var hashIn = new Uint8Array(passBytes.length + 20);
    hashIn.set(passBytes, 0); hashIn.set(salt, passBytes.length);
    var rounds = Math.ceil(encrLen / 20), stream = new Uint8Array(rounds * 20);
    for (var r = 0; r < rounds; r++) {
      var prev = sha1Bytes(hashIn);
      stream.set(prev, r * 20); hashIn.set(prev, passBytes.length);
    }
    var plain = new Uint8Array(encrLen);
    for (var k = 0; k < encrLen; k++) plain[k] = encrKey[k] ^ stream[k];

    var verifyIn = new Uint8Array(passBytes.length + plain.length);
    verifyIn.set(passBytes, 0); verifyIn.set(plain, passBytes.length);
    if (u8s(sha1Bytes(verifyIn)) !== u8s(check)) {
      throw new Error("Cannot recover key (wrong alias password, or corrupted entry)");
    }
    return plain; // PKCS#8 PrivateKeyInfo DER
  }

  // ---------------- Cert / chain helpers ----------------
  // Canonical DN key for issuer↔subject matching: sorted, lower-cased, trimmed.
  function dnKey(attrs) {
    if (!attrs || !attrs.length) return "";
    return attrs.map(function (a) {
      return (a.type || a.shortName || a.name || "") + "=" +
             (a.value == null ? "" : String(a.value)).trim().toLowerCase();
    }).sort().join("/");
  }
  function derToForgeCert(der) {
    return forge.pki.certificateFromAsn1(forge.asn1.fromDer(forge.util.createBuffer(u8s(der))));
  }
  function forgeCertToDer(cert) {
    return forge.util.binary.raw.decode(
      forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes()
    );
  }
  // Walk issuer -> subject from `leafCert` across all known certs in the JKS.
  // Stops at self-signed root, missing issuer, loop, or 16 hops.
  function assembleChain(leafCert, leafCertsForge, allEntries, leafCertsDer) {
    var pool = {};
    function add(cert, src, der) {
      var k = dnKey(cert.subject.attributes);
      if (!pool[k]) {
        pool[k] = {
          cert: cert,
          der: der || forgeCertToDer(cert),
          sourceAlias: src
        };
      }
    }
    leafCertsForge.forEach(function (c, i) {
      add(
        c,
        i === 0 ? "(leaf)" : "(bundled)",
        leafCertsDer && leafCertsDer[i]
      );
    });
    Object.keys(allEntries).forEach(function (alias) {
      var e = allEntries[alias];
      if (e.type !== "TrustedCertEntry") return;
      try {
        add(e._leafCert || derToForgeCert(e.certsDer[0]), alias, e.certsDer[0]);
      } catch (_) {}
    });
    var chain = [leafCert];
    var ders = [
      leafCertsDer && leafCertsDer[0]
        ? leafCertsDer[0]
        : forgeCertToDer(leafCert)
    ];
    var used = [], seen = {};
    seen[dnKey(leafCert.subject.attributes)] = true;
    var cur = leafCert;
    for (var step = 0; step < 16; step++) {
      var subjK = dnKey(cur.subject.attributes), issK = dnKey(cur.issuer.attributes);
      if (issK === subjK || !pool[issK] || seen[issK]) break;
      chain.push(pool[issK].cert);
      ders.push(pool[issK].der);
      used.push(pool[issK].sourceAlias);
      seen[issK] = true; cur = pool[issK].cert;
    }
    return { chain: chain, ders: ders, usedAliases: used };
  }

  // ---------------- Multi-key PKCS#12 builder (RFC 7292) ----------------
  // forge.pkcs12.toPkcs12Asn1 emits one keyBag per call, so we build the PFX
  // ourselves. Layout matches `keytool -importkeystore -deststoretype PKCS12`:
  // certs in a `data` ContentInfo, keys in another `data` ContentInfo with
  // each key shrouded individually, HMAC-SHA1 MAC over AuthenticatedSafe.
  function buildMultiEntryPfx(items, password) {
    var asn1 = forge.asn1, U = asn1.Class.UNIVERSAL, C = asn1.Class.CONTEXT_SPECIFIC, T = asn1.Type;
    var oids = forge.pki.oids;
    var seq   = function (v) { return asn1.create(U, T.SEQUENCE,    true,  v); };
    var set   = function (v) { return asn1.create(U, T.SET,         true,  v); };
    var oid   = function (i) { return asn1.create(U, T.OID,         false, asn1.oidToDer(i).getBytes()); };
    var oct   = function (b) { return asn1.create(U, T.OCTETSTRING, false, b); };
    var intv  = function (n) { return asn1.create(U, T.INTEGER,     false, asn1.integerToDer(n).getBytes()); };
    var nullv = function ()  { return asn1.create(U, T.NULL,        false, ""); };
    var bmp   = function (s) { return asn1.create(U, T.BMPSTRING,   false, s); };
    var ctx   = function (v) { return asn1.create(C, 0,             true,  v); };

    function bagAttrs(alias, lkid) {
      var attrs = [seq([oid(oids.friendlyName), set([bmp(alias)])])];
      if (lkid) attrs.push(seq([oid(oids.localKeyId), set([oct(lkid)])]));
      return set(attrs);
    }
    // kind: 'cert' or 'key'. localKeyId pairs leaf cert <-> key.
    function makeBag(kind, payload, alias, lkid) {
      if (kind === "cert") {
        var inner = seq([oid(oids.x509Certificate),
          ctx([oct(asn1.toDer(forge.pki.certificateToAsn1(payload)).getBytes())])]);
        return seq([oid(oids.certBag), ctx([inner]), bagAttrs(alias, lkid)]);
      }
      // wrapRsaPrivateKey is RSA-only; non-RSA forge keys serialize directly.
      var pkInfo = payload.n
        ? forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(payload))
        : forge.pki.privateKeyToAsn1(payload);
      var enc = forge.pki.encryptPrivateKeyInfo(pkInfo, password, { algorithm: "3des" });
      return seq([oid(oids.pkcs8ShroudedKeyBag), ctx([enc]), bagAttrs(alias, lkid)]);
    }

    var certBags = [], keyBags = [];
    items.forEach(function (it) {
      if (it.kind === "key") {
        keyBags.push(makeBag("key", it.privateKey, it.alias, it.localKeyId));
        it.certs.forEach(function (cert, i) {
          certBags.push(makeBag("cert", cert, it.alias, i === 0 ? it.localKeyId : null));
        });
      } else {
        certBags.push(makeBag("cert", it.cert, it.alias, null));
      }
    });

    var dataCI = function (sc) { return seq([oid(oids.data), ctx([oct(asn1.toDer(sc).getBytes())])]); };
    var authSafeBytes = asn1.toDer(seq([dataCI(seq(certBags)), dataCI(seq(keyBags))])).getBytes();

    // Salt MUST be a ByteBuffer — generateKey calls salt.length() internally.
    var macSalt = new forge.util.ByteBuffer(forge.random.getBytes(20)), macIter = 2048;
    var macKey  = forge.pkcs12.generateKey(password, macSalt, 3, macIter, 20);
    var hmac    = forge.hmac.create();
    hmac.start(forge.md.sha1.create(), macKey); hmac.update(authSafeBytes);

    return asn1.toDer(seq([
      intv(3),
      seq([oid(oids.data), ctx([oct(authSafeBytes)])]),
      seq([
        seq([seq([oid(oids.sha1), nullv()]), oct(hmac.getMac().getBytes())]),
        oct(macSalt.getBytes()), intv(macIter)
      ])
    ])).getBytes();
  }

  // ---------------- DOM builders ----------------
  function fieldRow(label, value) {
    var row = document.createElement("div");
    row.className = "field";
    row.innerHTML = '<div class="label"></div><div class="value"></div>';
    row.children[0].textContent = label; row.children[1].textContent = value;
    return row;
  }
  function entryRow(alias, type, subject, validUntil, isKey, idx) {
    var tr = document.createElement("tr");
    tr.innerHTML =
      '<td class="col-check"><input type="checkbox" data-alias-idx="' + idx + '" ' + (isKey ? "checked" : "") + ' /></td>' +
      '<td></td><td class="' + (isKey ? "type-key" : "type-cert") + '"></td><td></td><td></td>';
    tr.children[1].textContent = alias;
    tr.children[2].textContent = type;
    tr.children[3].textContent = subject;
    tr.children[4].textContent = validUntil;
    tr.dataset.alias = alias;
    return tr;
  }
  function entryCard(r) {
    var card = document.createElement("div");
    card.className = "entry-card";
    var title = document.createElement("div");
    title.className = "entry-card-title";
    title.innerHTML = '<span></span><span class="badge"></span>';
    title.children[0].textContent = r.alias; title.children[1].textContent = r.badge;
    card.appendChild(title);
    Object.keys(r.details).forEach(function (k) { card.appendChild(fieldRow(k, r.details[k])); });
    return card;
  }

  // ---------------- Inspect (file picked) ----------------
  function clearEntries(keepSource) {
    parsedKs = null;
    if (!keepSource) {
      sourceBytes = null;
      sourceFormat = null;
    }
    byId.tbody.innerHTML = "";
    byId.entriesSection.classList.add("hidden");
    byId.warning.textContent = ""; byId.warning.classList.remove("error");
  }
  function warnEntries(msg) {
    byId.entriesSection.classList.remove("hidden");
    byId.warning.classList.add("error"); byId.warning.textContent = msg;
  }
  // Sniff file bytes: FE ED FE ED is JKS; 0x30 starts a PKCS#12 ASN.1 sequence.
  function detectFormat(uint8) {
    if (
      uint8.length >= 4 &&
      uint8[0] === 0xFE &&
      uint8[1] === 0xED &&
      uint8[2] === 0xFE &&
      uint8[3] === 0xED
    ) return "jks";
    if (uint8.length >= 1 && uint8[0] === 0x30) return "p12";
    return "unknown";
  }

  function cacheParsedCertificates() {
    Object.keys(parsedKs.entries).forEach(function (alias) {
      var entry = parsedKs.entries[alias];
      if (!entry.certsDer || !entry.certsDer.length) return;
      try { entry._leafCert = entry._leafCert || derToForgeCert(entry.certsDer[0]); }
      catch (_) {}
    });
  }

  function renderPfxEntries() {
    var aliases = Object.keys(parsedKs.entries);
    var keyCount = 0, certCount = 0, frag = document.createDocumentFragment();
    aliases.forEach(function (alias, idx) {
      var entry = parsedKs.entries[alias], isKey = entry.type === "PrivateKeyEntry";
      if (isKey) keyCount++; else certCount++;
      var subject = "(unparsed)", validUntil = "—";
      if (entry._leafCert) {
        subject = formatDN(entry._leafCert.subject.attributes);
        validUntil = entry._leafCert.validity.notAfter.toISOString().substring(0, 10);
      }
      frag.appendChild(entryRow(
        alias,
        isKey ? "PrivateKey" : "TrustedCert",
        subject,
        validUntil,
        isKey,
        idx
      ));
    });
    byId.tbody.appendChild(frag);
    byId.subtitle.textContent =
      aliases.length + " entries found — " + keyCount + " key, " + certCount +
      " trusted cert. Tick the ones to include in the output PFX.";
  }

  function renderEntries() {
    byId.tbody.innerHTML = "";
    byId.warning.textContent = "";
    byId.warning.classList.remove("error");
    byId.entriesSection.classList.remove("hidden");
    if (!parsedKs || !Object.keys(parsedKs.entries).length) {
      byId.subtitle.textContent = "Keystore is empty — nothing to convert.";
      syncToggle();
      return;
    }
    cacheParsedCertificates();
    renderPfxEntries();
    syncToggle();
  }

  async function inspectFile() {
    if (!byId.file.files || !byId.file.files[0]) { clearEntries(); return; }
    if (typeof forge === "undefined" || typeof Jks === "undefined") {
      clearEntries();
      warnEntries("A local application library failed to load. Reload the page.");
      return;
    }
    var bytes;
    try { bytes = new Uint8Array(await readFileAsArrayBuffer(byId.file.files[0])); }
    catch (e) { clearEntries(); warnEntries("Failed to read file."); return; }

    var fmt = detectFormat(bytes);
    if (fmt === "unknown") { clearEntries(); warnEntries("Unrecognized file format. Expected JKS, P12, or PFX."); return; }
    sourceBytes = bytes;
    sourceFormat = fmt;
    if (fmt === "p12" && !byId.srcPass.value) {
      clearEntries(true);
      byId.entriesSection.classList.remove("hidden");
      byId.subtitle.textContent = "P12 / PFX detected — enter the source password to list entries.";
      return;
    }
    try {
      var verifyJks = fmt === "jks" && !!byId.srcPass.value;
      parsedKs = fmt === "jks"
        ? await parseJks(bytes, byId.srcPass.value, verifyJks)
        : parseP12(bytes, byId.srcPass.value);
    } catch (err) {
      clearEntries(true);
      warnEntries((err && err.message) || "Failed to parse keystore.");
      return;
    }
    renderEntries();
  }

  // ---------------- Selection helpers ----------------
  function rowBoxes() {
    return Array.prototype.slice.call(byId.tbody.querySelectorAll('input[type="checkbox"]'));
  }
  function syncToggle() {
    var b = rowBoxes();
    byId.selToggle.checked = b.length > 0 && b.every(function (x) { return x.checked; });
  }
  function setAll(on)    { rowBoxes().forEach(function (b) { b.checked = !!on; }); syncToggle(); }
  function setKeysOnly() {
    rowBoxes().forEach(function (box) {
      box.checked = box.closest("tr").children[2].classList.contains("type-key");
    });
    syncToggle();
  }

  // ---------------- Convert ----------------
  // Walks the selected aliases, decrypts each PrivateKeyEntry's key with the
  // store password, assembles its chain, computes a SHA-1(leafDER) localKeyId
  // for key↔leaf pairing, and feeds everything to buildMultiEntryPfx.
  async function buildItem(alias, sPass) {
    var entry = parsedKs.entries[alias];
    if (!entry) return null;
    var leaf = entry._leafCert || derToForgeCert(entry.certsDer[0]);
    var fingerprint = await sha256HexColon(entry.certsDer[0]);

    if (entry.type !== "PrivateKeyEntry") {
      return {
        item: { kind: "trusted", alias: alias, cert: leaf },
        render: { alias: alias, badge: "Trusted cert", details: {
          "Type": "TrustedCertEntry",
          "Subject":     formatDN(leaf.subject.attributes),
          "Issuer":      formatDN(leaf.issuer.attributes),
          "Valid From":  leaf.validity.notBefore.toISOString().substring(0, 10),
          "Valid Until": leaf.validity.notAfter .toISOString().substring(0, 10),
          "Serial":      leaf.serialNumber,
          "SHA-256":     fingerprint
        }}
      };
    }
    var privateKey;
    if (entry._privateKey) {
      // P12 / PFX path: forge already decrypted the key during parse.
      privateKey = entry._privateKey;
    } else {
      var keyDer;
      try { keyDer = decryptJksPrivateKey(entry.encryptedKey, sPass); }
      catch (e) { throw new Error('Failed to decrypt key for alias "' + alias + '": ' + e.message); }
      privateKey = forge.pki.privateKeyFromAsn1(forge.asn1.fromDer(forge.util.createBuffer(u8s(keyDer))));
    }
    var bundled    = [leaf].concat(entry.certsDer.slice(1).map(derToForgeCert));
    var assembled  = assembleChain(leaf, bundled, parsedKs.entries, entry.certsDer);

    var lkMd = forge.md.sha1.create();
    lkMd.update(u8s(entry.certsDer[0]));
    var localKeyId = lkMd.digest().getBytes();

    var keyType = privateKey.n ? "RSA" : (privateKey.curve ? "EC" : "Unknown");
    var keySize = privateKey.n ? privateKey.n.bitLength() : null;
    return {
      item: { kind: "key", alias: alias, privateKey: privateKey, certs: assembled.chain, localKeyId: localKeyId },
      render: { alias: alias, badge: "Private key + chain (" + assembled.chain.length + ")", details: {
        "Type":        "PrivateKeyEntry",
        "Key":         keyType + (keySize ? " " + keySize + "-bit" : ""),
        "Subject":     formatDN(leaf.subject.attributes),
        "Issuer":      formatDN(leaf.issuer.attributes),
        "Valid From":  leaf.validity.notBefore.toISOString().substring(0, 10),
        "Valid Until": leaf.validity.notAfter .toISOString().substring(0, 10),
        "Serial":      leaf.serialNumber,
        "SHA-256":     fingerprint,
        "Chain":       assembled.chain.map(function (c) { return formatDN(c.subject.attributes); }).join("  →  "),
        "Pulled In":   assembled.usedAliases.length ? assembled.usedAliases.join(", ") : "(none — chain bundled)"
      }}
    };
  }

  function setBusy(busy, label) {
    byId.convertBtn.disabled = busy;
    byId.convertBtnLabel.textContent = label;
  }

  async function convertPfx() {
    if (!byId.file.files || !byId.file.files[0]) {
      showResult("error", "Missing file", "Please select a JKS, P12, or PFX file."); return;
    }
    if (!parsedKs) { await inspectFile(); if (!parsedKs) return; }
    var sPass = byId.srcPass.value, dPass = byId.destPass.value;
    var outName = byId.destFilename.value.trim() || "output.pfx";

    if (!sPass || !dPass) {
      showResult("error", "Missing fields", "Source password and destination (PFX) password are required."); return;
    }
    if (typeof forge === "undefined") {
      showResult("error", "Library not loaded", "The local node-forge library failed to load. Reload the page."); return;
    }

    var selected = rowBoxes()
      .filter(function (b) { return b.checked; })
      .map(function (b) { return b.closest("tr").dataset.alias; });
    if (!selected.length) {
      showResult("error", "No entries selected", "Tick at least one entry in the table to include in the PFX."); return;
    }

    setBusy(true, "Converting…");
    try {
      // A trusted-certificate-only PFX export does not decrypt a key, so key
      // recovery alone cannot prove the JKS password or file integrity.
      if (sourceFormat === "jks") {
        await parseJks(sourceBytes, sPass, true);
      }

      var items = [], renderQueue = [];
      for (var i = 0; i < selected.length; i++) {
        var built = await buildItem(selected[i], sPass);
        if (built) { items.push(built.item); renderQueue.push(built.render); }
      }
      if (!items.length) throw new Error("Nothing to export — all selected entries failed to load.");

      var p12Der    = buildMultiEntryPfx(items, dPass);
      var sizeBytes = triggerDownload(outName, p12Der, "application/x-pkcs12");

      var keysOut    = items.filter(function (it) { return it.kind === "key"; }).length;
      var trustedOut = items.length - keysOut;
      showResult("success", "Conversion successful",
        "Downloaded: " + outName + " (" + (sizeBytes / 1024).toFixed(2) + " KB) — " +
        keysOut    + " key entr" + (keysOut === 1 ? "y" : "ies") + ", " +
        trustedOut + " trusted cert" + (trustedOut === 1 ? "" : "s") + ".");
      renderQueue.forEach(function (r) { byId.cards.appendChild(entryCard(r)); });
    } catch (err) {
      console.error(err);
      var msg = (err && err.message) ? err.message : String(err);
      if (/cannot recover|wrong|password|integrity|magic|version|MAC/i.test(msg)) {
        msg += " — double-check the source password.";
      }
      showResult("error", "Conversion failed", msg);
    } finally {
      setBusy(false, "Convert & Download");
    }
  }

  function addTruststoreMetrics(metrics, entryCount) {
    trustById.metrics.appendChild(fieldRow("Raw SHA-256", metrics.sha256));
    trustById.metrics.appendChild(fieldRow("Trusted entries", String(entryCount)));
    trustById.metrics.appendChild(fieldRow(
      "Raw size",
      metrics.rawSize + " bytes (" + (metrics.rawSize / 1024).toFixed(2) + " KiB)"
    ));
    trustById.metrics.appendChild(fieldRow(
      "Canonical base64",
      metrics.base64Characters + " bytes (" +
      (metrics.base64Characters / 1024).toFixed(2) + " KiB; no whitespace)"
    ));
    trustById.metrics.appendChild(fieldRow(
      "Azure CLI encoded",
      metrics.projectedEncodedSize + " bytes (" +
      (metrics.projectedEncodedSize / 1024).toFixed(2) +
      " KiB; LF after each 76-character line)"
    ));
    trustById.metrics.appendChild(fieldRow(
      "25 KiB ceiling",
      metrics.secretLimitBytes + " bytes"
    ));
    trustById.metrics.appendChild(fieldRow(
      "Remaining capacity",
      metrics.remainingEncodedBytes > 0
        ? metrics.remainingEncodedBytes + " encoded bytes"
        : metrics.remainingEncodedBytes === 0
          ? "0 bytes (the ceiling is blocked)"
          : "Exceeded by " + Math.abs(metrics.remainingEncodedBytes) + " encoded bytes"
    ));
    trustById.metrics.appendChild(fieldRow(
      "Warning threshold",
      metrics.encodedWarningBytes + " encoded bytes (90% of ceiling)"
    ));
    trustById.metrics.appendChild(fieldRow(
      "Practical raw maximum",
      metrics.maxRawSize + " bytes (" + (metrics.maxRawSize / 1024).toFixed(2) + " KiB)"
    ));
  }

  function validateCertificateOnlyJks(parsed) {
    if (!parsed.entries.length) {
      throw new Error("The JKS is empty. Add at least one trusted certificate before using this workflow.");
    }
    var privateEntries = parsed.entries.filter(function (entry) {
      return entry.type === "PrivateKeyEntry";
    });
    if (privateEntries.length) {
      throw new Error(
        "PrivateKeyEntry is not allowed in an AKV truststore (" +
        privateEntries.map(function (entry) { return entry.alias; }).join(", ") +
        "). Sanitize the JKS elsewhere so it contains TrustedCertEntry records only."
      );
    }
    var invalid = parsed.entries.filter(function (entry) {
      return entry.type !== "TrustedCertEntry" || !entry.certificates.length;
    });
    if (invalid.length) {
      throw new Error("Every JKS entry must be a non-empty TrustedCertEntry.");
    }
    return parsed;
  }

  function parseCertificateOnlyP12(value, password) {
    var bytes = value instanceof Uint8Array
      ? value
      : new Uint8Array(value);
    var p12;
    try {
      p12 = forge.pkcs12.pkcs12FromAsn1(
        forge.asn1.fromDer(forge.util.createBuffer(u8s(bytes))),
        true,
        password || ""
      );
    } catch (error) {
      var message = (error && error.message) || String(error);
      if (/MAC could not be verified|invalid password/i.test(message)) {
        throw new Error("Wrong password for the PKCS12 truststore");
      }
      throw new Error("Failed to parse PKCS12 truststore: " + message);
    }

    var privateAliases = [];
    var candidates = [];
    var certificateIndex = 0;
    p12.safeContents.forEach(function (safeContents) {
      safeContents.safeBags.forEach(function (bag) {
        var friendlyNames = bag.attributes && bag.attributes.friendlyName;
        var alias = friendlyNames && friendlyNames.length
          ? String(friendlyNames[0])
          : "certificate";
        if (
          bag.type === forge.pki.oids.pkcs8ShroudedKeyBag ||
          bag.type === forge.pki.oids.keyBag
        ) {
          privateAliases.push(alias);
          return;
        }
        if (bag.type !== forge.pki.oids.certBag || !bag.cert) return;
        certificateIndex++;
        candidates.push({
          alias: alias,
          certificate: forgeCertToDer(bag.cert),
          sourceId: "pkcs12-cert-" + certificateIndex
        });
      });
    });

    if (privateAliases.length) {
      throw new Error(
        "Private key material is not allowed in an AKV truststore (" +
        privateAliases.join(", ") +
        "). Use the Certificate / PFX tab for identity material."
      );
    }
    if (!candidates.length) {
      throw new Error("The PKCS12 truststore contains no trusted certificates.");
    }
    return candidates;
  }

  async function prepareExistingTruststore(value, password) {
    var sourceBytes = value instanceof Uint8Array
      ? new Uint8Array(value)
      : new Uint8Array(value);
    var inputFormat = detectFormat(sourceBytes);
    var truststoreBytes;
    var parsed;
    var normalized = false;
    var duplicatesRemoved = 0;

    if (inputFormat === "jks") {
      truststoreBytes = sourceBytes;
      parsed = await Jks.parse(truststoreBytes, {
        password: password,
        verifyIntegrity: true
      });
      validateCertificateOnlyJks(parsed);
    } else if (inputFormat === "p12") {
      var candidates = parseCertificateOnlyP12(sourceBytes, password);
      var converted = await Jks.createTruststore(candidates, password);
      truststoreBytes = converted.bytes;
      normalized = true;
      duplicatesRemoved = converted.duplicatesRemoved;
      parsed = await Jks.parse(truststoreBytes, {
        password: password,
        verifyIntegrity: true
      });
      validateCertificateOnlyJks(parsed);
    } else {
      throw new Error(
        "The selected file is neither a binary JKS nor PKCS12 data. " +
        "Truststore accepts .jks uploads containing either supported format."
      );
    }

    var metrics = await Jks.describeTruststore(truststoreBytes);
    var base64 = Jks.createBase64Artifacts(truststoreBytes);
    if (
      base64.canonicalSize !== metrics.base64Characters ||
      base64.azureCliWrappedSize !== metrics.projectedEncodedSize
    ) {
      throw new Error("Internal base64 size projection did not match the actual encoding.");
    }
    return {
      originalBytes: sourceBytes,
      truststoreBytes: truststoreBytes,
      inputFormat: inputFormat,
      normalized: normalized,
      duplicatesRemoved: duplicatesRemoved,
      parsed: parsed,
      metrics: metrics,
      canonicalBase64: base64.canonical,
      azureCliWrappedBase64: base64.azureCliWrapped
    };
  }

  function firstTrustedCommonName(parsed) {
    if (!parsed || !Array.isArray(parsed.entries)) return "";
    for (var i = 0; i < parsed.entries.length; i++) {
      var entry = parsed.entries[i];
      if (
        entry.type !== "TrustedCertEntry" ||
        !entry.certificates ||
        !entry.certificates.length
      ) {
        continue;
      }
      try {
        var cert = derToForgeCert(entry.certificates[0].der);
        var attrs = cert && cert.subject && cert.subject.attributes
          ? cert.subject.attributes
          : [];
        for (var j = 0; j < attrs.length; j++) {
          var attribute = attrs[j];
          if (
            attribute.shortName === "CN" ||
            attribute.name === "commonName" ||
            attribute.type === "2.5.4.3"
          ) {
            var value = String(attribute.value || "").trim();
            if (value) return value;
          }
        }
      } catch (_) {}
    }
    return "";
  }

  function sanitizeSecretNameFragment(value) {
    return String(value || "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/-+/g, "-")
      .replace(/^-+|-+$/g, "");
  }

  function deriveSuggestedSecretName(parsed, filename) {
    var commonName = sanitizeSecretNameFragment(firstTrustedCommonName(parsed));
    var fallback = sanitizeSecretNameFragment(
      String(filename || "truststore").replace(/\.jks$/i, "")
    );
    var base = commonName || fallback || "app-system";
    if (!/-truststore$/i.test(base)) {
      base += "-truststore";
    }
    if (base.length > 127) {
      base = base.slice(0, 127).replace(/-+$/g, "");
    }
    return base || "app-system-truststore";
  }

  function applySecretNameSuggestion(parsed, filename) {
    if (trustSecretNameTouched) return;
    trustById.secretName.value = deriveSuggestedSecretName(parsed, filename);
    syncSecretNameValidation();
  }

  function validateSecretName(value) {
    var name = String(value || "");
    if (!name.length) {
      return { valid: false, message: "Enter a secret name." };
    }
    if (name.length > 127) {
      return { valid: false, message: "Use no more than 127 characters." };
    }
    if (!/^[A-Za-z0-9-]+$/.test(name)) {
      return {
        valid: false,
        message: "Use letters, digits, and hyphens only; do not add .jks or any dots."
      };
    }
    return { valid: true, message: "Valid Azure Key Vault secret name." };
  }

  function showTrustResult(kind, title, message) {
    trustById.result.classList.remove("hidden", "success", "warning", "error");
    trustById.result.classList.add(kind);
    trustById.title.textContent = title;
    trustById.message.textContent = message || "";
    collapseTrustDetails();
    trustById.metrics.innerHTML = "";
    trustById.entries.innerHTML = "";
  }

  function renderTrustedEntries(entries) {
    var heading = document.createElement("strong");
    heading.textContent = "Verified TrustedCertEntry aliases";
    var list = document.createElement("ul");
    entries.forEach(function (entry) {
      var item = document.createElement("li");
      item.textContent = entry.alias;
      list.appendChild(item);
    });
    trustById.entries.appendChild(heading);
    trustById.entries.appendChild(list);
  }

  async function prepareTruststoreForAkv() {
    clearGeneratedTruststore();
    if (!trustById.file.files || !trustById.file.files[0]) {
      showTrustResult("error", "Missing JKS", "Select an existing .jks file.");
      return;
    }
    var file = trustById.file.files[0];
    if (!/\.jks$/i.test(file.name || "")) {
      showTrustResult("error", "JKS files only", "The Truststore tab accepts .jks files only.");
      return;
    }
    if (!trustById.password.value) {
      showTrustResult(
        "error",
        "Missing JKS password",
        "Enter the existing password so JKS integrity and entries can be verified."
      );
      return;
    }

    trustById.prepare.disabled = true;
    trustById.prepare.textContent = "Verifying…";
    try {
      var bytes = new Uint8Array(await readFileAsArrayBuffer(file));
      var prepared = await prepareExistingTruststore(bytes, trustById.password.value);
      applySecretNameSuggestion(prepared.parsed, file.name);
      var metrics = prepared.metrics;

      if (metrics.encodedSizeBlocked) {
        showTrustResult(
          "error",
          "AKV output blocked at 25 KiB",
          "The Azure CLI-compatible encoded value is " +
          metrics.projectedEncodedSize + " bytes. Values that reach or exceed " +
          metrics.secretLimitBytes + " bytes are blocked."
        );
        addTruststoreMetrics(metrics, prepared.parsed.entries.length);
        renderTrustedEntries(prepared.parsed.entries);
        return;
      }

      truststoreArtifact = {
        truststoreBytes: prepared.truststoreBytes,
        canonicalBase64: prepared.canonicalBase64,
        azureCliWrappedBase64: prepared.azureCliWrappedBase64,
        downloadName: base64DownloadName(file.name)
      };
      var warning = metrics.nearEncodedLimit;
      showTrustResult(
        warning ? "warning" : "success",
        warning
          ? "Verified — encoded size warning"
          : prepared.normalized
            ? "Normalized certificate-only PKCS12 to JKS"
            : "Verified certificate-only JKS",
        (prepared.normalized
          ? "The uploaded .jks file contained PKCS12 data. Its trusted certificates " +
            "were normalized to a certificate-only JKS using the entered password."
          : "The base64 value represents the entire original JKS byte-for-byte. " +
            "No keystore conversion or rebuild occurred.") +
        (warning ? " The encoded value is at or above the 90% warning threshold." : "")
      );
      addTruststoreMetrics(metrics, prepared.parsed.entries.length);
      renderTrustedEntries(prepared.parsed.entries);
      trustById.artifacts.classList.remove("hidden");
    } catch (error) {
      var message = (error && error.message) || String(error);
      if (/JKS integrity check failed/i.test(message)) {
        message = "JKS integrity verification failed. The password is wrong or the JKS was tampered with/corrupted.";
      }
      showTrustResult("error", "Truststore validation failed", message);
    } finally {
      trustById.prepare.disabled = false;
      trustById.prepare.textContent = "Verify & Prepare Base64";
    }
  }

  function activateTab(mode, focusTab) {
    var truststoreMode = mode === "truststore";
    byId.pfxTab.setAttribute("aria-selected", String(!truststoreMode));
    byId.pfxTab.setAttribute("tabindex", truststoreMode ? "-1" : "0");
    byId.truststoreTab.setAttribute("aria-selected", String(truststoreMode));
    byId.truststoreTab.setAttribute("tabindex", truststoreMode ? "0" : "-1");
    byId.pfxPanel.classList.toggle("hidden", truststoreMode);
    byId.truststorePanel.classList.toggle("hidden", !truststoreMode);
    if (focusTab) {
      (truststoreMode ? byId.truststoreTab : byId.pfxTab).focus();
    }
  }

  if (typeof module === "object" && module.exports) {
    module.exports = Object.freeze({
      detectFormat: detectFormat,
      parseP12: parseP12,
      validateCertificateOnlyJks: validateCertificateOnlyJks,
      prepareExistingTruststore: prepareExistingTruststore,
      firstTrustedCommonName: firstTrustedCommonName,
      deriveSuggestedSecretName: deriveSuggestedSecretName,
      validateSecretName: validateSecretName,
      buildCliCommand: buildCliCommand,
      base64DownloadName: base64DownloadName,
      setCopyButtonCopied: setCopyButtonCopied,
      resetCopyButtonState: resetCopyButtonState
    });
  }

  // ---------------- Form events ----------------
  byId.file    .addEventListener("change", inspectFile);
  // P12 / PFX inspection requires the source password (forge has to decrypt
  // the bag tree and verify the MAC). When the user types the password after
  // selecting a P12, re-trigger inspect so the entries table populates.
  byId.srcPass .addEventListener("blur", function () {
    if (byId.file.files && byId.file.files[0]) inspectFile();
  });
  byId.selAll  .addEventListener("click", function () { setAll(true); });
  byId.selNone .addEventListener("click", function () { setAll(false); });
  byId.selKeys .addEventListener("click", setKeysOnly);
  byId.selToggle.addEventListener("change", function () { setAll(byId.selToggle.checked); });
  byId.tbody   .addEventListener("change", function (e) {
    if (e.target && e.target.matches('input[type="checkbox"]')) syncToggle();
  });
  byId.form.addEventListener("submit", function (e) {
    e.preventDefault();
    convertPfx();
  });
  byId.form.addEventListener("reset", function () {
    byId.result.classList.add("hidden");
    byId.certDetails.innerHTML = ""; byId.cards.innerHTML = "";
    clearEntries(); resetToggles();
  });

  [byId.pfxTab, byId.truststoreTab].forEach(function (tab) {
    tab.addEventListener("click", function () {
      activateTab(tab.getAttribute("data-mode"), false);
    });
    tab.addEventListener("keydown", function (event) {
      var nextMode = null;
      if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
        nextMode = tab === byId.pfxTab ? "truststore" : "pfx";
      } else if (event.key === "Home") {
        nextMode = "pfx";
      } else if (event.key === "End") {
        nextMode = "truststore";
      }
      if (nextMode) {
        event.preventDefault();
        activateTab(nextMode, true);
      }
    });
  });

  function syncSecretNameValidation() {
    var validation = validateSecretName(trustById.secretName.value);
    trustById.secretNameStatus.textContent = validation.message;
    trustById.secretNameStatus.classList.toggle("error", !validation.valid);
    trustById.secretName.setAttribute("aria-invalid", String(!validation.valid));
    return validation.valid;
  }

  function copyWithStatus(value, successMessage, button) {
    copyText(value).then(function () {
      setCopyButtonCopied(button);
      setActionStatus(successMessage, false);
    }).catch(function (error) {
      resetCopyButtonState(button);
      setActionStatus(
        "Copy failed: " + ((error && error.message) || String(error)),
        true
      );
    });
  }

  trustById.form.addEventListener("submit", function (event) {
    event.preventDefault();
    prepareTruststoreForAkv();
  });
  trustById.form.addEventListener("reset", function () {
    setTimeout(function () {
      trustSecretNameTouched = false;
      clearGeneratedTruststore();
      trustById.result.classList.add("hidden");
      trustById.metrics.innerHTML = "";
      trustById.entries.innerHTML = "";
      collapseTrustDetails();
      syncSecretNameValidation();
      resetToggles();
    }, 0);
  });
  trustById.file.addEventListener("change", function () {
    clearGeneratedTruststore();
    trustById.result.classList.add("hidden");
    collapseTrustDetails();
  });
  trustById.secretName.addEventListener("input", function () {
    trustSecretNameTouched = true;
    syncSecretNameValidation();
  });
  trustById.copySecretName.addEventListener("click", function () {
    if (!syncSecretNameValidation()) {
      setActionStatus("Fix the secret name before copying it.", true);
      return;
    }
    copyWithStatus(trustById.secretName.value, "Secret name copied.", trustById.copySecretName);
  });
  trustById.copyContentType.addEventListener("click", function () {
    copyWithStatus(
      "application/x-java-keystore",
      "Content type copied.",
      trustById.copyContentType
    );
  });
  trustById.copyTagKey.addEventListener("click", function () {
    copyWithStatus("file-encoding", "Tag key copied.", trustById.copyTagKey);
  });
  trustById.copyTagValue.addEventListener("click", function () {
    copyWithStatus("base64", "Tag value copied.", trustById.copyTagValue);
  });
  trustById.copyBase64.addEventListener("click", function () {
    if (!truststoreArtifact) return;
    copyWithStatus(
      truststoreArtifact.canonicalBase64,
      "Canonical base64 copied.",
      trustById.copyBase64
    );
  });
  trustById.downloadBase64.addEventListener("click", function () {
    if (!truststoreArtifact) return;
    triggerTextDownload(
      truststoreArtifact.downloadName,
      truststoreArtifact.canonicalBase64,
      "text/plain;charset=utf-8"
    );
    setActionStatus("Downloaded " + truststoreArtifact.downloadName + ".", false);
  });
  trustById.toggleBase64.addEventListener("click", function () {
    if (!truststoreArtifact) return;
    var showing = trustById.base64View.classList.contains("hidden");
    trustById.base64View.classList.toggle("hidden", !showing);
    trustById.base64Output.value = showing ? truststoreArtifact.canonicalBase64 : "";
    trustById.toggleBase64.textContent = showing ? "Hide base64" : "Show base64";
    trustById.toggleBase64.setAttribute("aria-expanded", String(showing));
  });
  syncSecretNameValidation();
  activateTab("pfx", false);
})();

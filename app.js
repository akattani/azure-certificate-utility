/*
 * Azure Certificate Utility — JKS / P12 / PFX -> PFX (PKCS#12) Converter.
 * Runs 100% in the browser. node-forge handles X.509 / RSA-EC / PKCS#12
 * primitives; JKS parsing and the multi-entry PKCS#12 builder are inline.
 * The input is auto-detected from the first byte: 0xFE = JKS, 0x30 = P12/PFX
 * (both share PKCS#12 bytes; the extension is just convention).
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
    selAll: $("select-all"), selNone: $("select-none"), selKeys: $("select-keys")
  };
  var parsedKs = null; // populated by inspectFile(), consumed by convert()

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
    byId.result.classList.remove("hidden", "success", "error");
    byId.result.classList.add(kind);
    byId.title.textContent = title;
    byId.msg.textContent = message || "";
    byId.certDetails.innerHTML = "";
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
  function triggerDownload(filename, byteString) {
    var blob = new Blob([forge.util.binary.raw.decode(byteString)], { type: "application/x-pkcs12" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
    return blob.size;
  }
  // SHA-1 of a Uint8Array, returned as a Uint8Array.
  function sha1Bytes(uint8) {
    var md = forge.md.sha1.create();
    md.update(u8s(uint8));
    return forge.util.binary.raw.decode(md.digest().getBytes());
  }

  // ---------------- JKS parser (Sun JavaKeyStore format) ----------------
  // Magic 0xFEEDFEED, version 1|2, then [tag, alias UTF, creation int64, ...].
  // Tag 1 = PrivateKeyEntry: encryptedKey blob (Sun PBE-SHA1) + cert chain.
  // Tag 2 = TrustedCertEntry: single cert.
  function parseJks(uint8) {
    var off = 0;
    function u16() { var v = (uint8[off] << 8) | uint8[off + 1]; off += 2; return v >>> 0; }
    function u32() {
      var v = uint8[off] * 0x1000000 + ((uint8[off + 1] << 16) | (uint8[off + 2] << 8) | uint8[off + 3]);
      off += 4; return v >>> 0;
    }
    function bytes(n) { var out = uint8.subarray(off, off + n); off += n; return out; }
    function utf()    { var n = u16(); return new TextDecoder("utf-8").decode(bytes(n)); }

    if (u32() !== 0xFEEDFEED) throw new Error("Not a JKS file (bad magic). PKCS#12 / JCEKS keystores are not supported.");
    var version = u32();
    if (version !== 1 && version !== 2) throw new Error("Unsupported JKS version: " + version);
    var entryCount = u32(), entries = {};
    for (var i = 0; i < entryCount; i++) {
      var tag = u32(), alias = utf();
      off += 8; // skip int64 creation date
      if (tag === 1) {
        var encryptedKey = bytes(u32()).slice();
        var chainLen = u32(), chain = [];
        for (var c = 0; c < chainLen; c++) {
          if (version === 2) utf();
          chain.push(bytes(u32()).slice());
        }
        entries[alias] = { type: "PrivateKeyEntry", encryptedKey: encryptedKey, certsDer: chain };
      } else if (tag === 2) {
        if (version === 2) utf();
        entries[alias] = { type: "TrustedCertEntry", certsDer: [bytes(u32()).slice()] };
      } else {
        throw new Error("Unknown JKS entry tag: " + tag);
      }
    }
    return { version: version, entries: entries };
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
  // Walk issuer -> subject from `leafCert` across all known certs in the JKS.
  // Stops at self-signed root, missing issuer, loop, or 16 hops.
  function assembleChain(leafCert, leafCertsForge, allEntries) {
    var pool = {};
    function add(cert, src) {
      var k = dnKey(cert.subject.attributes);
      if (!pool[k]) pool[k] = { cert: cert, sourceAlias: src };
    }
    leafCertsForge.forEach(function (c, i) { add(c, i === 0 ? "(leaf)" : "(bundled)"); });
    Object.keys(allEntries).forEach(function (alias) {
      var e = allEntries[alias];
      if (e.type !== "TrustedCertEntry") return;
      try { add(e._leafCert || derToForgeCert(e.certsDer[0]), alias); } catch (_) {}
    });
    var chain = [leafCert], used = [], seen = {};
    seen[dnKey(leafCert.subject.attributes)] = true;
    var cur = leafCert;
    for (var step = 0; step < 16; step++) {
      var subjK = dnKey(cur.subject.attributes), issK = dnKey(cur.issuer.attributes);
      if (issK === subjK || !pool[issK] || seen[issK]) break;
      chain.push(pool[issK].cert); used.push(pool[issK].sourceAlias);
      seen[issK] = true; cur = pool[issK].cert;
    }
    return { chain: chain, usedAliases: used };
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
  function clearEntries() {
    parsedKs = null;
    byId.tbody.innerHTML = "";
    byId.entriesSection.classList.add("hidden");
    byId.warning.textContent = ""; byId.warning.classList.remove("error");
  }
  function warnEntries(msg) {
    byId.warning.classList.add("error"); byId.warning.textContent = msg;
  }
  // Sniff first byte: 0xFE = JKS magic, 0x30 = ASN.1 SEQUENCE = PKCS#12.
  function detectFormat(uint8) {
    if (uint8.length >= 4 && uint8[0] === 0xFE && uint8[1] === 0xED) return "jks";
    if (uint8.length >= 1 && uint8[0] === 0x30) return "p12";
    return "unknown";
  }
  async function inspectFile() {
    if (!byId.file.files || !byId.file.files[0]) { clearEntries(); return; }
    if (typeof forge === "undefined") { warnEntries("node-forge failed to load. Reload the page."); return; }
    var bytes;
    try { bytes = new Uint8Array(await readFileAsArrayBuffer(byId.file.files[0])); }
    catch (e) { clearEntries(); warnEntries("Failed to read file."); return; }

    var fmt = detectFormat(bytes);
    if (fmt === "unknown") { clearEntries(); warnEntries("Unrecognized file format. Expected JKS, P12, or PFX."); return; }
    if (fmt === "p12" && !byId.srcPass.value) {
      clearEntries();
      byId.entriesSection.classList.remove("hidden");
      byId.subtitle.textContent = "P12 / PFX detected — enter the source password to list entries.";
      return;
    }
    try {
      parsedKs = (fmt === "jks") ? parseJks(bytes) : parseP12(bytes, byId.srcPass.value);
    } catch (err) {
      clearEntries();
      warnEntries((err && err.message) || "Failed to parse keystore.");
      return;
    }

    byId.tbody.innerHTML = "";
    var aliases = Object.keys(parsedKs.entries);
    byId.entriesSection.classList.remove("hidden");
    if (!aliases.length) { byId.subtitle.textContent = "Keystore is empty — nothing to convert."; return; }

    // Cache the parsed forge cert on each entry so convert() can skip reparsing.
    var keyCount = 0, certCount = 0, frag = document.createDocumentFragment();
    aliases.forEach(function (alias, idx) {
      var entry = parsedKs.entries[alias], isKey = entry.type === "PrivateKeyEntry";
      if (isKey) keyCount++; else certCount++;
      var subject = "(unparsed)", validUntil = "—";
      try {
        entry._leafCert = derToForgeCert(entry.certsDer[0]);
        subject    = formatDN(entry._leafCert.subject.attributes);
        validUntil = entry._leafCert.validity.notAfter.toISOString().substring(0, 10);
      } catch (_) {}
      frag.appendChild(entryRow(alias, isKey ? "PrivateKey" : "TrustedCert", subject, validUntil, isKey, idx));
    });
    byId.tbody.appendChild(frag);
    byId.subtitle.textContent =
      aliases.length + " entries found — " + keyCount + " key, " + certCount +
      " trusted cert. Tick the ones to include in the output PFX.";
    syncToggle();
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
    rowBoxes().forEach(function (b) { b.checked = b.closest("tr").children[2].classList.contains("type-key"); });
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
    var assembled  = assembleChain(leaf, bundled, parsedKs.entries);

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

  async function convert() {
    if (!byId.file.files || !byId.file.files[0]) {
      showResult("error", "Missing file", "Please select a .jks file."); return;
    }
    if (!parsedKs) { await inspectFile(); if (!parsedKs) return; }
    var sPass = byId.srcPass.value, dPass = byId.destPass.value;
    var outName = byId.destFilename.value.trim() || "output.pfx";

    if (!sPass || !dPass) {
      showResult("error", "Missing fields", "Source password and destination (PFX) password are required."); return;
    }
    if (typeof forge === "undefined") {
      showResult("error", "Library not loaded", "node-forge failed to load. Please check your internet connection and reload the page."); return;
    }

    var selected = rowBoxes()
      .filter(function (b) { return b.checked; })
      .map(function (b) { return b.closest("tr").dataset.alias; });
    if (!selected.length) {
      showResult("error", "No entries selected", "Tick at least one entry in the table to include in the PFX."); return;
    }

    byId.convertBtn.disabled = true; byId.convertBtn.textContent = "Converting…";
    try {
      var items = [], renderQueue = [];
      for (var i = 0; i < selected.length; i++) {
        var built = await buildItem(selected[i], sPass);
        if (built) { items.push(built.item); renderQueue.push(built.render); }
      }
      if (!items.length) throw new Error("Nothing to export — all selected entries failed to load.");

      var p12Der    = buildMultiEntryPfx(items, dPass);
      var sizeBytes = triggerDownload(outName, p12Der);

      var keysOut    = items.filter(function (it) { return it.kind === "key"; }).length;
      var trustedOut = items.length - keysOut;
      showResult("success", "Conversion successful",
        "Downloaded: " + outName + " (" + (sizeBytes / 1024).toFixed(2) + " KB) — " +
        keysOut    + " key entr" + (keysOut === 1 ? "y" : "ies") + ", " +
        trustedOut + " trusted cert" + (trustedOut === 1 ? "" : "s") + ".");
      byId.certDetails.innerHTML = ""; byId.cards.innerHTML = "";
      renderQueue.forEach(function (r) { byId.cards.appendChild(entryCard(r)); });
    } catch (err) {
      console.error(err);
      var msg = (err && err.message) ? err.message : String(err);
      if (/cannot recover|wrong|password|integrity|magic|version|MAC/i.test(msg)) {
        msg += " — double-check the source password.";
      }
      showResult("error", "Conversion failed", msg);
      byId.cards.innerHTML = "";
    } finally {
      byId.convertBtn.disabled = false; byId.convertBtn.textContent = "Convert & Download";
    }
  }

  // ---------------- Form events ----------------
  byId.file    .addEventListener("change", inspectFile);
  // P12 / PFX inspection requires the source password (forge has to decrypt
  // the bag tree and verify the MAC). When the user types the password after
  // selecting a P12, re-trigger inspect so the entries table populates.
  byId.srcPass .addEventListener("blur",  function () { if (!parsedKs && byId.file.files && byId.file.files[0]) inspectFile(); });
  byId.selAll  .addEventListener("click", function () { setAll(true); });
  byId.selNone .addEventListener("click", function () { setAll(false); });
  byId.selKeys .addEventListener("click", setKeysOnly);
  byId.selToggle.addEventListener("change", function () { setAll(byId.selToggle.checked); });
  byId.tbody   .addEventListener("change", function (e) {
    if (e.target && e.target.matches('input[type="checkbox"]')) syncToggle();
  });
  byId.form.addEventListener("submit", function (e) { e.preventDefault(); convert(); });
  byId.form.addEventListener("reset", function () {
    byId.result.classList.add("hidden");
    byId.certDetails.innerHTML = ""; byId.cards.innerHTML = "";
    clearEntries(); resetToggles();
  });
})();

/*
 * Azure Certificate Utility.
 *
 * Mode 1 preserves the existing JKS / P12 / PFX -> PFX converter.
 * Mode 2 emits a deterministic, certificate-only Sun JKS v2 truststore for
 * storage as a base64-encoded Azure Key Vault secret.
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
    appSubtitle: $("app-subtitle"), sourceHint: $("source-hint"),
    destFilenameLabel: $("dest-filename-label"), destPassLabel: $("dest-pass-label"),
    destPassHint: $("dest-pass-hint"), truststoreNote: $("truststore-note"),
    cliHelp: $("cli-help"), convertBtnLabel: $("convert-btn-label")
  };
  var parsedKs = null; // populated by inspectFile(), consumed by conversion
  var sourceBytes = null;
  var sourceFormat = null;
  var truststoreCandidates = [];
  var suggestedFilename = "output.pfx";

  function currentMode() {
    var selected = document.querySelector('input[name="utility-mode"]:checked');
    return selected ? selected.value : "pfx";
  }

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
  function truststoreEntryRow(candidate, idx) {
    var tr = document.createElement("tr");
    var typeClass = candidate.role === "leaf" ? "type-key" : "type-cert";
    tr.innerHTML =
      '<td class="col-check"><input type="checkbox" data-candidate-idx="' + idx + '" ' +
      (candidate.defaultSelected ? "checked" : "") + ' /></td>' +
      '<td></td><td class="' + typeClass + '"></td><td></td><td></td>';
    tr.children[1].textContent = candidate.requestedAlias;
    tr.children[2].textContent = candidate.label;
    tr.children[3].textContent = candidate.subject;
    tr.children[4].textContent = candidate.validUntil;
    tr.dataset.candidateIdx = String(idx);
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

  function certDisplay(cert) {
    return {
      subject: formatDN(cert.subject.attributes),
      issuer: formatDN(cert.issuer.attributes),
      validFrom: cert.validity.notBefore.toISOString().substring(0, 10),
      validUntil: cert.validity.notAfter.toISOString().substring(0, 10),
      serial: cert.serialNumber
    };
  }

  function makeTruststoreCandidate(sourceAlias, requestedAlias, role, label, cert, der, defaultSelected, sequence) {
    var display = certDisplay(cert);
    return {
      id: sourceAlias + "|" + role + "|" + sequence,
      sourceAlias: sourceAlias,
      requestedAlias: requestedAlias,
      role: role,
      label: label,
      certificate: der,
      cert: cert,
      subject: display.subject,
      issuer: display.issuer,
      validFrom: display.validFrom,
      validUntil: display.validUntil,
      serial: display.serial,
      defaultSelected: defaultSelected
    };
  }

  function buildTruststoreCandidates(entries) {
    var candidates = [];
    Object.keys(entries).sort().forEach(function (alias) {
      var entry = entries[alias];
      if (!entry.certsDer || !entry.certsDer.length) return;

      if (entry.type === "TrustedCertEntry") {
        try {
          var trustedCert = entry._leafCert || derToForgeCert(entry.certsDer[0]);
          candidates.push(makeTruststoreCandidate(
            alias,
            alias,
            "trusted",
            "TrustedCertEntry (trust anchor)",
            trustedCert,
            entry.certsDer[0],
            true,
            0
          ));
        } catch (error) {
          console.warn('Cannot expose trusted certificate "' + alias + '":', error);
        }
        return;
      }

      try {
        var bundled = entry.certsDer.map(derToForgeCert);
        var assembled = assembleChain(bundled[0], bundled, entries, entry.certsDer);
        assembled.chain.forEach(function (cert, chainIndex) {
          var isLeaf = chainIndex === 0;
          var isRoot = !isLeaf &&
            dnKey(cert.subject.attributes) === dnKey(cert.issuer.attributes);
          var role = isLeaf ? "leaf" : (isRoot ? "root" : "intermediate");
          var requestedAlias = isLeaf
            ? alias + "-leaf"
            : alias + "-" + role + "-" + chainIndex;
          candidates.push(makeTruststoreCandidate(
            alias,
            requestedAlias,
            role,
            isLeaf
              ? "PrivateKeyEntry leaf (leaf pinning)"
              : isRoot
                ? "PrivateKeyEntry root (opt-in trust anchor)"
                : "PrivateKeyEntry intermediate (opt-in trust anchor)",
            cert,
            assembled.ders[chainIndex],
            isLeaf,
            chainIndex
          ));
        });
      } catch (error) {
        console.warn('Cannot expose certificate chain for "' + alias + '":', error);
      }
    });
    return candidates;
  }

  // ---------------- Inspect (file picked) ----------------
  function clearEntries(keepSource) {
    parsedKs = null;
    truststoreCandidates = [];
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

  function renderTruststoreEntries() {
    truststoreCandidates = buildTruststoreCandidates(parsedKs.entries);
    var frag = document.createDocumentFragment();
    truststoreCandidates.forEach(function (candidate, idx) {
      frag.appendChild(truststoreEntryRow(candidate, idx));
    });
    byId.tbody.appendChild(frag);

    var trustedCount = truststoreCandidates.filter(function (candidate) {
      return candidate.role === "trusted";
    }).length;
    var leafCount = truststoreCandidates.filter(function (candidate) {
      return candidate.role === "leaf";
    }).length;
    var intermediateCount = truststoreCandidates.filter(function (candidate) {
      return candidate.role === "intermediate";
    }).length;
    var rootCount = truststoreCandidates.filter(function (candidate) {
      return candidate.role === "root";
    }).length;
    byId.subtitle.textContent =
      truststoreCandidates.length + " certificates exposed — " +
      trustedCount + " trusted, " + leafCount + " private-entry leaf, " +
      intermediateCount + " intermediate, " + rootCount + " root. " +
      "Trusted certificates and leaf pinning are selected by default; " +
      "intermediate/root trust anchors are opt-in.";
    if (sourceFormat === "jks" && !byId.srcPass.value) {
      byId.subtitle.textContent += " Enter the source password before generation so JKS integrity can be verified.";
    }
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
    if (currentMode() === "truststore") renderTruststoreEntries();
    else renderPfxEntries();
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
      if (currentMode() === "truststore") {
        var idx = Number(box.closest("tr").dataset.candidateIdx);
        box.checked = !!truststoreCandidates[idx] && truststoreCandidates[idx].defaultSelected;
      } else {
        box.checked = box.closest("tr").children[2].classList.contains("type-key");
      }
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

  function addTruststoreMetrics(metrics, entryCount, duplicatesRemoved) {
    byId.certDetails.appendChild(fieldRow("SHA-256 (raw JKS)", metrics.sha256));
    byId.certDetails.appendChild(fieldRow("Entry count", String(entryCount)));
    byId.certDetails.appendChild(fieldRow(
      "Raw size",
      metrics.rawSize + " bytes (" + (metrics.rawSize / 1024).toFixed(2) + " KiB)"
    ));
    byId.certDetails.appendChild(fieldRow(
      "Azure CLI base64 size",
      metrics.projectedEncodedSize + " bytes (" +
      (metrics.projectedEncodedSize / 1024).toFixed(2) +
      " KiB; encodebytes with LF every 76 characters)"
    ));
    byId.certDetails.appendChild(fieldRow("Deduplicated", String(duplicatesRemoved)));
    byId.certDetails.appendChild(fieldRow(
      "Password requirement",
      "Destination password must equal connector truststoreFilePassword"
    ));
  }

  function selectedTruststoreCandidates() {
    return rowBoxes()
      .filter(function (box) { return box.checked; })
      .map(function (box) {
        return truststoreCandidates[Number(box.closest("tr").dataset.candidateIdx)];
      })
      .filter(Boolean);
  }

  async function createTruststore() {
    if (!byId.file.files || !byId.file.files[0]) {
      showResult("error", "Missing file", "Please select a JKS, P12, or PFX file.");
      return;
    }
    if (!parsedKs) { await inspectFile(); if (!parsedKs) return; }

    var sPass = byId.srcPass.value;
    var dPass = byId.destPass.value;
    var outName = byId.destFilename.value.trim() || "truststore.jks";
    if (!sPass || !dPass) {
      showResult(
        "error",
        "Missing fields",
        "Source and destination passwords are required. The destination password must equal connector truststoreFilePassword."
      );
      return;
    }
    if (typeof Jks === "undefined") {
      showResult("error", "Library not loaded", "The local JKS module failed to load. Reload the page.");
      return;
    }

    var selected = selectedTruststoreCandidates();
    if (!selected.length) {
      showResult("error", "No certificates selected", "Select at least one certificate for the truststore.");
      return;
    }

    setBusy(true, "Building truststore…");
    try {
      // Re-open with the current source password immediately before writing.
      // For JKS this verifies the SHA-1 integrity trailer. For PKCS#12,
      // node-forge verifies the source MAC while parsing.
      if (sourceFormat === "jks") {
        await parseJks(sourceBytes, sPass, true);
      } else if (sourceFormat === "p12") {
        parseP12(sourceBytes, sPass);
      } else {
        throw new Error("The source format is no longer available; select the file again.");
      }

      var built = await Jks.createTruststore(selected.map(function (candidate) {
        return {
          alias: candidate.requestedAlias,
          certificate: candidate.certificate,
          sourceId: candidate.id,
          metadata: {
            sourceAlias: candidate.sourceAlias,
            role: candidate.label,
            subject: candidate.subject,
            issuer: candidate.issuer,
            validUntil: candidate.validUntil
          }
        };
      }), dPass);
      var metrics = await Jks.describeTruststore(built.bytes);

      if (metrics.encodedSizeBlocked) {
        showResult(
          "error",
          "Truststore not downloaded",
          "The projected line-wrapped base64 secret value is " +
          metrics.projectedEncodedSize + " bytes, which reaches or exceeds the 25 KiB limit. " +
          "Remove certificates and try again."
        );
        addTruststoreMetrics(metrics, built.entries.length, built.duplicatesRemoved);
        return;
      }

      triggerDownload(outName, built.bytes, "application/x-java-keystore");
      var resultKind = metrics.nearRawLimit ? "warning" : "success";
      var resultTitle = metrics.nearRawLimit
        ? "Truststore downloaded — size warning"
        : "Truststore created";
      var resultMessage =
        "Downloaded " + outName + " as a certificate-only Sun JKS v2 truststore. " +
        "Destination password must equal connector truststoreFilePassword.";
      if (metrics.nearRawLimit) {
        resultMessage += " Raw JKS size is at or above 16 KiB; review the projected encoded size before upload.";
      }
      showResult(resultKind, resultTitle, resultMessage);
      addTruststoreMetrics(metrics, built.entries.length, built.duplicatesRemoved);

      built.entries.forEach(function (entry) {
        var metadata = entry.metadata || {};
        byId.cards.appendChild(entryCard({
          alias: entry.alias,
          badge: "TrustedCertEntry",
          details: {
            "Source alias": metadata.sourceAlias || "(deduplicated source)",
            "Selection": metadata.role || "Certificate",
            "Subject": metadata.subject || "(not available)",
            "Issuer": metadata.issuer || "(not available)",
            "Valid Until": metadata.validUntil || "(not available)",
            "Certificate SHA-256": entry.sha256
          }
        }));
      });
    } catch (err) {
      console.error(err);
      var message = (err && err.message) ? err.message : String(err);
      if (/wrong|password|integrity|MAC/i.test(message)) {
        message += " — double-check the source password.";
      }
      showResult("error", "Truststore creation failed", message);
    } finally {
      setBusy(false, "Create Truststore & Download");
    }
  }

  async function submitCurrentMode() {
    if (currentMode() === "truststore") await createTruststore();
    else await convertPfx();
  }

  function applyModeUi() {
    var truststoreMode = currentMode() === "truststore";
    var nextSuggestion = truststoreMode ? "truststore.jks" : "output.pfx";
    if (!byId.destFilename.value.trim() || byId.destFilename.value === suggestedFilename) {
      byId.destFilename.value = nextSuggestion;
    }
    suggestedFilename = nextSuggestion;

    byId.appSubtitle.textContent = truststoreMode
      ? "Create a certificate-only JKS truststore for an Azure Key Vault secret"
      : "Convert a JKS, P12, or PFX keystore to a PFX file";
    byId.sourceHint.textContent = truststoreMode
      ? "Select a .jks, .p12, or .pfx source; private-key bytes are never written to the output"
      : "Select a .jks, .p12, or .pfx file from your device";
    byId.destFilenameLabel.textContent = truststoreMode
      ? "Output JKS filename"
      : "Output PFX filename";
    byId.destPassLabel.textContent = truststoreMode
      ? "Truststore password"
      : "PFX password";
    byId.destPass.placeholder = truststoreMode
      ? "Must match truststoreFilePassword"
      : "Destination store password";
    byId.destPassHint.classList.toggle("hidden", !truststoreMode);
    byId.truststoreNote.classList.toggle("hidden", !truststoreMode);
    byId.cliHelp.classList.toggle("hidden", !truststoreMode);
    byId.selKeys.textContent = truststoreMode ? "Defaults" : "Keys only";
    byId.convertBtnLabel.textContent = truststoreMode
      ? "Create Truststore & Download"
      : "Convert & Download";
    byId.result.classList.add("hidden");
  }

  if (typeof module === "object" && module.exports) {
    module.exports = Object.freeze({
      detectFormat: detectFormat,
      parseP12: parseP12,
      buildTruststoreCandidates: buildTruststoreCandidates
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
  document.querySelectorAll('input[name="utility-mode"]').forEach(function (input) {
    input.addEventListener("change", function () {
      applyModeUi();
      if (byId.file.files && byId.file.files[0]) inspectFile();
    });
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
    submitCurrentMode();
  });
  byId.form.addEventListener("reset", function () {
    byId.result.classList.add("hidden");
    byId.certDetails.innerHTML = ""; byId.cards.innerHTML = "";
    clearEntries(); resetToggles();
    setTimeout(applyModeUi, 0);
  });
  applyModeUi();
})();

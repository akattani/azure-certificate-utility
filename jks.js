/*
 * Minimal Sun JavaKeyStore (JKS) v1/v2 reader and deterministic v2
 * certificate-only writer. This module has no runtime dependency on
 * node-forge and works in browsers through Web Crypto.
 */
(function (root, factory) {
  "use strict";

  var api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.Jks = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var MAGIC = 0xFEEDFEED;
  var VERSION_2 = 2;
  var PRIVATE_KEY_TAG = 1;
  var TRUSTED_CERT_TAG = 2;
  var DIGEST_LENGTH = 20;
  var BASE64_LINE_LENGTH = 76;
  var RAW_WARNING_BYTES = 16 * 1024;
  var SECRET_LIMIT_BYTES = 25 * 1024;
  var ENCODED_WARNING_BYTES = Math.floor(SECRET_LIMIT_BYTES * 0.9);
  var WHITENER = new Uint8Array([
    77, 105, 103, 104, 116, 121, 32, 65, 112,
    104, 114, 111, 100, 105, 116, 101
  ]); // "Mighty Aphrodite"

  function toUint8Array(value) {
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) {
      return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    throw new TypeError("Expected binary data as Uint8Array or ArrayBuffer");
  }

  function copyBytes(value) {
    return new Uint8Array(toUint8Array(value));
  }

  function concatBytes(parts) {
    var total = parts.reduce(function (sum, part) {
      return sum + part.length;
    }, 0);
    var joined = new Uint8Array(total);
    var offset = 0;
    parts.forEach(function (part) {
      joined.set(part, offset);
      offset += part.length;
    });
    return joined;
  }

  function getSubtleCrypto() {
    var cryptoObject = typeof globalThis !== "undefined" ? globalThis.crypto : null;
    if (!cryptoObject || !cryptoObject.subtle) {
      throw new Error("Web Crypto is required for JKS integrity and fingerprint operations");
    }
    return cryptoObject.subtle;
  }

  async function digest(algorithm, bytes) {
    var result = await getSubtleCrypto().digest(algorithm, toUint8Array(bytes));
    return new Uint8Array(result);
  }

  function bytesEqual(left, right) {
    if (left.length !== right.length) return false;
    var difference = 0;
    for (var i = 0; i < left.length; i++) {
      difference |= left[i] ^ right[i];
    }
    return difference === 0;
  }

  function hex(bytes) {
    return Array.prototype.map.call(bytes, function (value) {
      return value.toString(16).padStart(2, "0");
    }).join("").toUpperCase();
  }

  function compareStrings(left, right) {
    return left < right ? -1 : (left > right ? 1 : 0);
  }

  function passwordToUtf16Be(password) {
    var value = String(password);
    var bytes = new Uint8Array(value.length * 2);
    for (var i = 0; i < value.length; i++) {
      var codeUnit = value.charCodeAt(i);
      bytes[i * 2] = (codeUnit >>> 8) & 0xFF;
      bytes[i * 2 + 1] = codeUnit & 0xFF;
    }
    return bytes;
  }

  function encodeModifiedUtf8(value) {
    var text = String(value);
    var output = [];
    for (var i = 0; i < text.length; i++) {
      var codeUnit = text.charCodeAt(i);
      if (codeUnit >= 0x0001 && codeUnit <= 0x007F) {
        output.push(codeUnit);
      } else if (codeUnit <= 0x07FF) {
        output.push(
          0xC0 | ((codeUnit >>> 6) & 0x1F),
          0x80 | (codeUnit & 0x3F)
        );
      } else {
        output.push(
          0xE0 | ((codeUnit >>> 12) & 0x0F),
          0x80 | ((codeUnit >>> 6) & 0x3F),
          0x80 | (codeUnit & 0x3F)
        );
      }
    }
    return new Uint8Array(output);
  }

  function decodeModifiedUtf8(value) {
    var bytes = toUint8Array(value);
    var codeUnits = [];
    var offset = 0;

    function continuation(index) {
      if (index >= bytes.length || (bytes[index] & 0xC0) !== 0x80) {
        throw new Error("Malformed Java modified UTF-8 sequence");
      }
      return bytes[index] & 0x3F;
    }

    while (offset < bytes.length) {
      var first = bytes[offset++];
      if (first <= 0x7F) {
        codeUnits.push(first);
      } else if ((first & 0xE0) === 0xC0) {
        var second = continuation(offset++);
        var twoByteValue = ((first & 0x1F) << 6) | second;
        if (twoByteValue !== 0 && twoByteValue < 0x80) {
          throw new Error("Overlong Java modified UTF-8 sequence");
        }
        codeUnits.push(twoByteValue);
      } else if ((first & 0xF0) === 0xE0) {
        var middle = continuation(offset++);
        var last = continuation(offset++);
        var threeByteValue = ((first & 0x0F) << 12) | (middle << 6) | last;
        if (threeByteValue < 0x0800) {
          throw new Error("Overlong Java modified UTF-8 sequence");
        }
        codeUnits.push(threeByteValue);
      } else {
        throw new Error("Unsupported Java modified UTF-8 lead byte");
      }
    }

    var chunks = [];
    for (var i = 0; i < codeUnits.length; i += 4096) {
      chunks.push(String.fromCharCode.apply(null, codeUnits.slice(i, i + 4096)));
    }
    return chunks.join("");
  }

  function Reader(bytes, limit) {
    this.bytes = bytes;
    this.offset = 0;
    this.limit = limit;
  }

  Reader.prototype.ensure = function (length) {
    if (!Number.isSafeInteger(length) || length < 0 || length > this.limit - this.offset) {
      throw new Error("Truncated or malformed JKS data");
    }
  };

  Reader.prototype.readU16 = function () {
    this.ensure(2);
    var value = (this.bytes[this.offset] * 0x100) + this.bytes[this.offset + 1];
    this.offset += 2;
    return value;
  };

  Reader.prototype.readU32 = function () {
    this.ensure(4);
    var value =
      (this.bytes[this.offset] * 0x1000000) +
      (this.bytes[this.offset + 1] * 0x10000) +
      (this.bytes[this.offset + 2] * 0x100) +
      this.bytes[this.offset + 3];
    this.offset += 4;
    return value >>> 0;
  };

  Reader.prototype.readBytes = function (length) {
    this.ensure(length);
    var value = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return value;
  };

  Reader.prototype.readUtf = function () {
    return decodeModifiedUtf8(this.readBytes(this.readU16()));
  };

  Reader.prototype.readInt64 = function () {
    return {
      high: this.readU32(),
      low: this.readU32()
    };
  };

  function Writer() {
    this.parts = [];
  }

  Writer.prototype.writeU16 = function (value) {
    if (!Number.isInteger(value) || value < 0 || value > 0xFFFF) {
      throw new Error("Value does not fit in an unsigned 16-bit field");
    }
    this.parts.push(new Uint8Array([(value >>> 8) & 0xFF, value & 0xFF]));
  };

  Writer.prototype.writeU32 = function (value) {
    if (!Number.isInteger(value) || value < 0 || value > 0xFFFFFFFF) {
      throw new Error("Value does not fit in an unsigned 32-bit field");
    }
    this.parts.push(new Uint8Array([
      (value >>> 24) & 0xFF,
      (value >>> 16) & 0xFF,
      (value >>> 8) & 0xFF,
      value & 0xFF
    ]));
  };

  Writer.prototype.writeBytes = function (value) {
    this.parts.push(copyBytes(value));
  };

  Writer.prototype.writeUtf = function (value) {
    var encoded = encodeModifiedUtf8(value);
    if (encoded.length > 0xFFFF) {
      throw new Error("JKS alias or certificate type exceeds Java writeUTF limit");
    }
    this.writeU16(encoded.length);
    this.writeBytes(encoded);
  };

  Writer.prototype.writeZeroInt64 = function () {
    this.parts.push(new Uint8Array(8));
  };

  Writer.prototype.toUint8Array = function () {
    return concatBytes(this.parts);
  };

  async function integrityDigest(body, password) {
    return digest("SHA-1", concatBytes([
      passwordToUtf16Be(password),
      WHITENER,
      body
    ]));
  }

  async function parse(value, options) {
    var bytes = copyBytes(value);
    var settings = options || {};
    if (bytes.length < 12 + DIGEST_LENGTH) {
      throw new Error("JKS file is too short");
    }

    var bodyLength = bytes.length - DIGEST_LENGTH;
    var body = bytes.slice(0, bodyLength);
    var storedDigest = bytes.slice(bodyLength);
    var reader = new Reader(body, body.length);

    if (reader.readU32() !== MAGIC) {
      throw new Error("Not a JKS file (bad magic)");
    }
    var version = reader.readU32();
    if (version !== 1 && version !== VERSION_2) {
      throw new Error("Unsupported JKS version: " + version);
    }

    var entryCount = reader.readU32();
    var entries = [];
    for (var i = 0; i < entryCount; i++) {
      var tag = reader.readU32();
      var alias = reader.readUtf();
      var timestamp = reader.readInt64();

      if (tag === PRIVATE_KEY_TAG) {
        var encryptedKey = reader.readBytes(reader.readU32());
        var chainLength = reader.readU32();
        var certificates = [];
        for (var chainIndex = 0; chainIndex < chainLength; chainIndex++) {
          var keyCertType = version === VERSION_2 ? reader.readUtf() : "X.509";
          certificates.push({
            type: keyCertType,
            der: reader.readBytes(reader.readU32())
          });
        }
        entries.push({
          tag: tag,
          type: "PrivateKeyEntry",
          alias: alias,
          timestamp: timestamp,
          encryptedKey: encryptedKey,
          certificates: certificates
        });
      } else if (tag === TRUSTED_CERT_TAG) {
        var trustedCertType = version === VERSION_2 ? reader.readUtf() : "X.509";
        entries.push({
          tag: tag,
          type: "TrustedCertEntry",
          alias: alias,
          timestamp: timestamp,
          certificates: [{
            type: trustedCertType,
            der: reader.readBytes(reader.readU32())
          }]
        });
      } else {
        throw new Error("Unknown JKS entry tag: " + tag);
      }
    }

    if (reader.offset !== body.length) {
      throw new Error("Unexpected data before the JKS integrity trailer");
    }

    var hasPassword = Object.prototype.hasOwnProperty.call(settings, "password");
    if (settings.verifyIntegrity === true && !hasPassword) {
      throw new Error("A password is required to verify JKS integrity");
    }

    var integrityVerified = null;
    if (hasPassword && settings.verifyIntegrity !== false) {
      var calculatedDigest = await integrityDigest(body, settings.password);
      if (!bytesEqual(calculatedDigest, storedDigest)) {
        throw new Error("JKS integrity check failed (wrong password or corrupted file)");
      }
      integrityVerified = true;
    }

    return {
      version: version,
      entries: entries,
      integrityVerified: integrityVerified,
      storedDigest: storedDigest
    };
  }

  async function normalizeCertificates(candidates) {
    if (!Array.isArray(candidates)) {
      throw new TypeError("Certificate candidates must be an array");
    }

    var prepared = await Promise.all(candidates.map(async function (candidate, index) {
      if (!candidate || !candidate.certificate) {
        throw new Error("Certificate candidate #" + (index + 1) + " has no DER bytes");
      }
      var certificate = copyBytes(candidate.certificate);
      if (!certificate.length) {
        throw new Error("Certificate candidate #" + (index + 1) + " is empty");
      }
      var fingerprint = hex(await digest("SHA-256", certificate));
      var alias = candidate.alias == null || String(candidate.alias).length === 0
        ? "certificate"
        : String(candidate.alias);
      return {
        requestedAlias: alias,
        certificate: certificate,
        sha256: fingerprint,
        sourceId: candidate.sourceId == null ? "" : String(candidate.sourceId),
        metadata: candidate.metadata || null
      };
    }));

    prepared.sort(function (left, right) {
      return compareStrings(left.sha256, right.sha256) ||
        compareStrings(left.requestedAlias, right.requestedAlias) ||
        compareStrings(left.sourceId, right.sourceId);
    });

    var byFingerprint = Object.create(null);
    prepared.forEach(function (candidate) {
      var existing = byFingerprint[candidate.sha256];
      if (!existing) {
        byFingerprint[candidate.sha256] = {
          requestedAlias: candidate.requestedAlias,
          certificate: candidate.certificate,
          sha256: candidate.sha256,
          sourceIds: candidate.sourceId ? [candidate.sourceId] : [],
          metadata: candidate.metadata
        };
        return;
      }
      if (compareStrings(candidate.requestedAlias, existing.requestedAlias) < 0) {
        existing.requestedAlias = candidate.requestedAlias;
        existing.metadata = candidate.metadata;
      }
      if (candidate.sourceId) existing.sourceIds.push(candidate.sourceId);
    });

    var unique = Object.keys(byFingerprint).map(function (fingerprint) {
      var entry = byFingerprint[fingerprint];
      entry.sourceIds.sort(compareStrings);
      return entry;
    });
    unique.sort(function (left, right) {
      return compareStrings(left.requestedAlias, right.requestedAlias) ||
        compareStrings(left.sha256, right.sha256);
    });

    var usedAliases = Object.create(null);
    unique.forEach(function (entry) {
      var base = entry.requestedAlias;
      var alias = base;
      var suffix = 2;
      while (usedAliases[alias.toLowerCase()]) {
        alias = base + "-" + suffix++;
      }
      usedAliases[alias.toLowerCase()] = true;
      entry.alias = alias;
    });
    unique.sort(function (left, right) {
      return compareStrings(left.alias, right.alias);
    });

    return {
      entries: unique,
      duplicatesRemoved: candidates.length - unique.length
    };
  }

  async function createTruststore(candidates, password) {
    var normalized = await normalizeCertificates(candidates);
    var writer = new Writer();
    writer.writeU32(MAGIC);
    writer.writeU32(VERSION_2);
    writer.writeU32(normalized.entries.length);

    normalized.entries.forEach(function (entry) {
      writer.writeU32(TRUSTED_CERT_TAG);
      writer.writeUtf(entry.alias);
      writer.writeZeroInt64();
      writer.writeUtf("X.509");
      writer.writeU32(entry.certificate.length);
      writer.writeBytes(entry.certificate);
    });

    var body = writer.toUint8Array();
    var trailer = await integrityDigest(body, password);
    return {
      bytes: concatBytes([body, trailer]),
      entries: normalized.entries,
      duplicatesRemoved: normalized.duplicatesRemoved
    };
  }

  function encodeBase64(value) {
    var bytes = toUint8Array(value);
    var alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var output = "";
    for (var offset = 0; offset < bytes.length; offset += 3) {
      var first = bytes[offset];
      var hasSecond = offset + 1 < bytes.length;
      var hasThird = offset + 2 < bytes.length;
      var second = hasSecond ? bytes[offset + 1] : 0;
      var third = hasThird ? bytes[offset + 2] : 0;
      var value24 = (first << 16) | (second << 8) | third;
      output +=
        alphabet[(value24 >>> 18) & 0x3F] +
        alphabet[(value24 >>> 12) & 0x3F] +
        (hasSecond ? alphabet[(value24 >>> 6) & 0x3F] : "=") +
        (hasThird ? alphabet[value24 & 0x3F] : "=");
    }
    return output;
  }

  function wrapBase64(value, lineLength) {
    var text = String(value);
    var width = lineLength == null ? BASE64_LINE_LENGTH : lineLength;
    if (!Number.isSafeInteger(width) || width <= 0) {
      throw new TypeError("Base64 line length must be a positive integer");
    }
    if (!text.length) return "";
    var lines = [];
    for (var offset = 0; offset < text.length; offset += width) {
      lines.push(text.slice(offset, offset + width));
    }
    return lines.join("\n") + "\n";
  }

  function createBase64Artifacts(value) {
    var canonical = encodeBase64(value);
    var azureCliWrapped = wrapBase64(canonical);
    return {
      canonical: canonical,
      azureCliWrapped: azureCliWrapped,
      canonicalSize: canonical.length,
      azureCliWrappedSize: azureCliWrapped.length
    };
  }

  function projectAzureCliBase64Size(rawSize) {
    if (!Number.isSafeInteger(rawSize) || rawSize < 0) {
      throw new TypeError("Raw size must be a non-negative integer");
    }
    var base64Characters = 4 * Math.ceil(rawSize / 3);
    var lineBreaks = base64Characters === 0
      ? 0
      : Math.ceil(base64Characters / BASE64_LINE_LENGTH);
    return {
      base64Characters: base64Characters,
      lineBreaks: lineBreaks,
      projectedBytes: base64Characters + lineBreaks
    };
  }

  function maxRawSizeForSecretLimit(limitBytes) {
    if (!Number.isSafeInteger(limitBytes) || limitBytes < 0) {
      throw new TypeError("Secret limit must be a non-negative integer");
    }
    var low = 0;
    var high = Math.floor(limitBytes * 3 / 4) + 3;
    while (low < high) {
      var middle = Math.ceil((low + high) / 2);
      if (projectAzureCliBase64Size(middle).projectedBytes <= limitBytes) {
        low = middle;
      } else {
        high = middle - 1;
      }
    }
    return low;
  }

  async function describeTruststore(value) {
    var bytes = toUint8Array(value);
    var projection = projectAzureCliBase64Size(bytes.length);
    var remaining = SECRET_LIMIT_BYTES - projection.projectedBytes;
    return {
      sha256: hex(await digest("SHA-256", bytes)),
      rawSize: bytes.length,
      base64Characters: projection.base64Characters,
      lineBreaks: projection.lineBreaks,
      projectedEncodedSize: projection.projectedBytes,
      remainingEncodedBytes: remaining,
      secretLimitBytes: SECRET_LIMIT_BYTES,
      encodedWarningBytes: ENCODED_WARNING_BYTES,
      maxRawSize: maxRawSizeForSecretLimit(SECRET_LIMIT_BYTES - 1),
      nearRawLimit: bytes.length >= RAW_WARNING_BYTES,
      nearEncodedLimit: projection.projectedBytes >= ENCODED_WARNING_BYTES,
      encodedSizeBlocked: projection.projectedBytes >= SECRET_LIMIT_BYTES
    };
  }

  return Object.freeze({
    constants: Object.freeze({
      magic: MAGIC,
      version: VERSION_2,
      privateKeyTag: PRIVATE_KEY_TAG,
      trustedCertTag: TRUSTED_CERT_TAG,
      rawWarningBytes: RAW_WARNING_BYTES,
      secretLimitBytes: SECRET_LIMIT_BYTES,
      encodedWarningBytes: ENCODED_WARNING_BYTES,
      base64LineLength: BASE64_LINE_LENGTH
    }),
    encodeModifiedUtf8: encodeModifiedUtf8,
    decodeModifiedUtf8: decodeModifiedUtf8,
    passwordToUtf16Be: passwordToUtf16Be,
    parse: parse,
    normalizeCertificates: normalizeCertificates,
    createTruststore: createTruststore,
    encodeBase64: encodeBase64,
    wrapBase64: wrapBase64,
    createBase64Artifacts: createBase64Artifacts,
    projectAzureCliBase64Size: projectAzureCliBase64Size,
    maxRawSizeForSecretLimit: maxRawSizeForSecretLimit,
    describeTruststore: describeTruststore
  });
});

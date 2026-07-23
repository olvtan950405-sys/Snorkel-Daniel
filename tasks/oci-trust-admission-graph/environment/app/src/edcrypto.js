'use strict';

// Ed25519 signature verification, using the Node standard-library crypto module.
//
// The signer's public key arrives as 64 lowercase hex characters (raw 32 bytes) and the
// signature as 128 hex characters (raw 64 bytes). This module only checks a signature; the
// message it is verified against is fixed by docs/trust-contract.md and assembled by the
// canonical-tag module.

const crypto = require('crypto');

function fromHex(s, byteLen) {
  if (typeof s !== 'string' || !/^[0-9a-f]*$/.test(s) || s.length !== byteLen * 2) {
    return null;
  }
  return Buffer.from(s, 'hex');
}

function base64url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function verify(publicKeyHex, message, signatureHex) {
  const pub = fromHex(publicKeyHex, 32);
  const sig = fromHex(signatureHex, 64);
  if (pub === null || sig === null) return false;
  let keyObj;
  try {
    keyObj = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: base64url(pub) },
      format: 'jwk',
    });
  } catch (e) {
    return false;
  }
  try {
    return crypto.verify(null, Buffer.from(message, 'utf8'), keyObj, sig);
  } catch (e) {
    return false;
  }
}

module.exports = { verify };

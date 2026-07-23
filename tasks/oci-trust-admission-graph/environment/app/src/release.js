'use strict';

// Case well-formedness (see docs/trust-contract.md).
//
// A case is well-formed only if the release, signed tag, refs, attestation, and hooks all
// have the required shapes. This module makes no trust decision; it only validates shape.

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function nonEmptyString(m, k) {
  return isObject(m) && typeof m[k] === 'string' && m[k] !== '';
}

function validRelease(release) {
  if (!isObject(release)) return false;
  for (const k of ['repo', 'tag', 'target_commit', 'image_digest']) {
    if (!nonEmptyString(release, k)) return false;
  }
  return true;
}

function validTag(tag) {
  if (!isObject(tag)) return false;
  for (const k of ['repo', 'tag', 'target_commit', 'signer_key_id', 'signature']) {
    if (!nonEmptyString(tag, k)) return false;
  }
  return true;
}

function validStringMap(m) {
  if (!isObject(m)) return false;
  for (const k of Object.keys(m)) {
    if (typeof m[k] !== 'string') return false;
  }
  return true;
}

function validHooks(hooks) {
  if (!isObject(hooks)) return false;
  for (const k of Object.keys(hooks)) {
    const h = hooks[k];
    if (!isObject(h)) return false;
    if (typeof h.installed !== 'boolean') return false;
    if (typeof h.enabled !== 'boolean') return false;
  }
  return true;
}

function wellFormed(kase) {
  if (!isObject(kase)) return false;
  if (!validRelease(kase.release)) return false;
  if (!validTag(kase.tag)) return false;
  if (!validStringMap(kase.refs)) return false;
  if (!validStringMap(kase.attestation)) return false;
  if (!validHooks(kase.hooks)) return false;
  return true;
}

module.exports = { wellFormed, isObject, nonEmptyString };

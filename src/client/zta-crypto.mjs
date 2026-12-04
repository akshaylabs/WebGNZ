/**
 * Browser-side Zero-Trust cryptography via native WebCrypto API.
 * - Ephemeral ECDSA P-256 identity keypair (signs every signal)
 * - Ephemeral ECDH P-256 keypair (derives E2E AES-256-GCM file key + SAS)
 * - Per-chunk AES-256-GCM encryption with unique IV & AAD
 */

const textEncoder = new TextEncoder();

const SAS_WORDS = [
  'amber', 'anchor', 'atlas', 'aurora', 'beacon', 'birch', 'breeze', 'canyon',
  'cedar', 'cipher', 'comet', 'coral', 'crest', 'delta', 'ember', 'falcon',
  'fjord', 'flint', 'frost', 'glacier', 'harbor', 'horizon', 'indigo', 'ivory',
  'jasper', 'kestrel', 'lagoon', 'lumen', 'meadow', 'mirage', 'nebula', 'nexus',
  'nova', 'obsidian', 'onyx', 'orbit', 'osprey', 'prism', 'pulse', 'quartz',
  'raven', 'ridge', 'ripple', 'sable', 'saffron', 'sequoia', 'solstice', 'spark',
  'spire', 'summit', 'timber', 'topaz', 'torrent', 'tundra', 'vector', 'velvet',
  'verge', 'vortex', 'willow', 'zephyr', 'zenith', 'zircon', 'cobalt', 'cinder',
];

export function toHex(bytes) {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function toBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < arr.length; i += chunk) {
    binary += String.fromCharCode(...arr.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function fromBase64(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export async function sha256Hex(input) {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', data);
  return toHex(digest);
}

export function randomHex(byteCount = 16) {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

export function buildSignalSigningInput({
  roomId,
  fromPeerId,
  targetPeerId,
  signalType,
  seq,
  nonce,
  payloadJson,
}) {
  return [
    'webgnz-sig-v1',
    roomId || '',
    fromPeerId || '',
    targetPeerId || '',
    signalType || '',
    String(seq ?? 0),
    nonce || '',
    payloadJson || '',
  ].join('\n');
}

export async function createPeerSessionKeys(displayName = 'Peer') {
  const [identityPair, ecdhPair] = await Promise.all([
    crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']),
    crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']),
  ]);

  const [identityJwkObj, ecdhJwkObj] = await Promise.all([
    crypto.subtle.exportKey('jwk', identityPair.publicKey),
    crypto.subtle.exportKey('jwk', ecdhPair.publicKey),
  ]);

  const identityPubkeyJwk = JSON.stringify({
    crv: identityJwkObj.crv,
    kty: identityJwkObj.kty,
    x: identityJwkObj.x,
    y: identityJwkObj.y,
  });
  const ecdhPubkeyJwk = JSON.stringify({
    crv: ecdhJwkObj.crv,
    kty: ecdhJwkObj.kty,
    x: ecdhJwkObj.x,
    y: ecdhJwkObj.y,
  });

  const fingerprintSha256 = await sha256Hex(identityPubkeyJwk);
  const peerId = `p-${fingerprintSha256.slice(0, 16)}`;

  return {
    identity: {
      peerId,
      displayName: displayName.trim() || 'Anonymous Peer',
      identityPubkeyJwk,
      ecdhPubkeyJwk,
      fingerprintSha256,
    },
    identityPrivateKey: identityPair.privateKey,
    ecdhPrivateKey: ecdhPair.privateKey,
  };
}

export async function signSignal(privateKey, fields) {
  const input = buildSignalSigningInput(fields);
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    textEncoder.encode(input)
  );
  return toBase64(sig);
}

export async function verifySignalEvent(event) {
  const sender = event.senderIdentity;
  if (!sender?.identityPubkeyJwk || !sender?.fingerprintSha256) {
    return { ok: false, reason: 'Missing sender identity' };
  }
  const computedFp = await sha256Hex(sender.identityPubkeyJwk);
  if (computedFp !== sender.fingerprintSha256) {
    return { ok: false, reason: 'Sender fingerprint mismatch' };
  }
  // Server-generated lifecycle events carry empty signatureB64
  if (
    (event.signalType === 'peer_joined' || event.signalType === 'peer_left') &&
    !event.signatureB64
  ) {
    return { ok: true, serverLifecycle: true };
  }
  if (!event.signatureB64) {
    return { ok: false, reason: 'Missing peer ECDSA signature' };
  }
  try {
    const jwk = JSON.parse(sender.identityPubkeyJwk);
    const key = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const input = buildSignalSigningInput({
      roomId: event.roomId,
      fromPeerId: event.fromPeerId,
      targetPeerId: event.targetPeerId,
      signalType: event.signalType,
      seq: event.seq,
      nonce: event.nonce,
      payloadJson: event.payloadJson,
    });
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      fromBase64(event.signatureB64),
      textEncoder.encode(input)
    );
    return ok ? { ok: true } : { ok: false, reason: 'Invalid ECDSA signature' };
  } catch (err) {
    return { ok: false, reason: err?.message || 'Signature verification error' };
  }
}

export async function derivePeerSharedSecrets(myEcdhPrivateKey, remoteIdentity, myFp) {
  const remoteJwk = JSON.parse(remoteIdentity.ecdhPubkeyJwk);
  const remoteEcdhKey = await crypto.subtle.importKey(
    'jwk',
    remoteJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: remoteEcdhKey },
    myEcdhPrivateKey,
    256
  );

  const hkdfBaseKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, [
    'deriveKey',
    'deriveBits',
  ]);

  const sortedFps = [myFp, remoteIdentity.fingerprintSha256].sort().join(':');
  const salt = await crypto.subtle.digest('SHA-256', textEncoder.encode(sortedFps));

  const fileKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: textEncoder.encode('webgnz-e2e-file-v1'),
    },
    hkdfBaseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const sasBits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: textEncoder.encode('webgnz-zta-sas-v1'),
    },
    hkdfBaseKey,
    64
  );
  const sasBytes = new Uint8Array(sasBits);
  const num = (((sasBytes[0] << 16) | (sasBytes[1] << 8) | sasBytes[2]) % 900000) + 100000;
  const w1 = SAS_WORDS[sasBytes[3] % SAS_WORDS.length];
  const w2 = SAS_WORDS[sasBytes[4] % SAS_WORDS.length];
  const w3 = SAS_WORDS[sasBytes[5] % SAS_WORDS.length];
  const sasCode = `${String(num).slice(0, 3)}-${String(num).slice(3)} · ${w1}-${w2}-${w3}`;

  return { fileKey, sasCode };
}

export async function encryptChunk(aesKey, fileIdHex, chunkIndex, plainBytes) {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const aad = textEncoder.encode(`webgnz-chunk:${fileIdHex}:${chunkIndex}`);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    plainBytes
  );
  return { iv, ciphertext: new Uint8Array(cipherBuf) };
}

export async function decryptChunk(aesKey, fileIdHex, chunkIndex, iv, ciphertext) {
  const aad = textEncoder.encode(`webgnz-chunk:${fileIdHex}:${chunkIndex}`);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    ciphertext
  );
  return new Uint8Array(plainBuf);
}

export function formatShortFingerprint(fpHex) {
  if (!fpHex) return '';
  return fpHex
    .slice(0, 24)
    .toUpperCase()
    .match(/.{1,4}/g)
    .join(':');
}

import crypto, { webcrypto } from 'node:crypto';

const subtle = webcrypto.subtle;
const textEncoder = new TextEncoder();

function base64UrlEncode(buf) {
  return Buffer.from(buf).toString('base64url');
}

function base64UrlDecode(str) {
  return Buffer.from(str, 'base64url');
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Canonical signing string shared identically by browser and server.
 */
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

/**
 * Validates PeerIdentity structure and verifies fingerprint_sha256 == sha256(identityPubkeyJwk).
 */
export async function validatePeerIdentity(peer) {
  if (!peer || !peer.peerId || !peer.identityPubkeyJwk || !peer.fingerprintSha256) {
    return { ok: false, reason: 'Missing required PeerIdentity fields' };
  }
  if (peer.peerId.length < 8 || peer.peerId.length > 64) {
    return { ok: false, reason: 'Invalid peerId length' };
  }
  const expectedFp = sha256Hex(peer.identityPubkeyJwk);
  if (!timingSafeEqualStr(expectedFp, peer.fingerprintSha256)) {
    return { ok: false, reason: 'Identity fingerprint mismatch' };
  }
  try {
    const jwk = JSON.parse(peer.identityPubkeyJwk);
    if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
      return { ok: false, reason: 'Identity key must be EC P-256 JWK' };
    }
    if (jwk.d) {
      return { ok: false, reason: 'Private key material must never be sent to server' };
    }
    await subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    if (peer.ecdhPubkeyJwk) {
      const ecdh = JSON.parse(peer.ecdhPubkeyJwk);
      if (ecdh.kty !== 'EC' || ecdh.crv !== 'P-256' || ecdh.d) {
        return { ok: false, reason: 'ECDH key must be public EC P-256 JWK' };
      }
    }
    return { ok: true, jwk };
  } catch {
    return { ok: false, reason: 'Malformed JWK in PeerIdentity' };
  }
}

export async function verifyPeerSignature(identityPubkeyJwkStr, signingInput, signatureB64) {
  if (!signatureB64) return false;
  try {
    const jwk = JSON.parse(identityPubkeyJwkStr);
    const key = await subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const sigBytes = Buffer.from(signatureB64, 'base64');
    return await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      sigBytes,
      textEncoder.encode(signingInput)
    );
  } catch {
    return false;
  }
}

export class TokenAuthority {
  constructor(secret = crypto.randomBytes(32)) {
    this.secret = Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret), 'utf8');
  }

  issue({ roomId, peerId, role, ttlSeconds = 1800 }) {
    const now = Math.floor(Date.now() / 1000);
    const exp = now + Math.max(30, Math.min(ttlSeconds, 86400));
    const payload = {
      v: 1,
      roomId,
      peerId,
      role,
      jti: crypto.randomUUID(),
      iat: now,
      exp,
    };
    const body = base64UrlEncode(JSON.stringify(payload));
    const sig = base64UrlEncode(
      crypto.createHmac('sha256', this.secret).update(body).digest()
    );
    return { token: `${body}.${sig}`, expiresAtUnix: exp };
  }

  verify(token) {
    if (!token || typeof token !== 'string') {
      return { ok: false, reason: 'Missing bearer token' };
    }
    const parts = token.split('.');
    if (parts.length !== 2) {
      return { ok: false, reason: 'Malformed bearer token' };
    }
    const [body, sig] = parts;
    const expectedSig = base64UrlEncode(
      crypto.createHmac('sha256', this.secret).update(body).digest()
    );
    if (!timingSafeEqualStr(sig, expectedSig)) {
      return { ok: false, reason: 'Invalid token signature' };
    }
    try {
      const payload = JSON.parse(base64UrlDecode(body).toString('utf8'));
      const now = Math.floor(Date.now() / 1000);
      if (typeof payload.exp !== 'number' || payload.exp < now) {
        return { ok: false, reason: 'Session token expired' };
      }
      if (!payload.roomId || !payload.peerId || !payload.role) {
        return { ok: false, reason: 'Incomplete token claims' };
      }
      return { ok: true, claims: payload };
    } catch {
      return { ok: false, reason: 'Corrupt token payload' };
    }
  }
}

/**
 * Generates ICE server list with STUN + ephemeral coturn REST HMAC-SHA1 TURN credentials.
 */
export function mintIceServers({
  peerId,
  stunUrls = ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'],
  turnUrls = [],
  turnSecret = '',
  turnTtlSeconds = 600,
}) {
  const servers = [];
  if (stunUrls.length > 0) {
    servers.push({
      urls: stunUrls,
      username: '',
      credential: '',
    });
  }
  const expiresAtUnix = Math.floor(Date.now() / 1000) + turnTtlSeconds;
  if (turnUrls.length > 0 && turnSecret) {
    const username = `${expiresAtUnix}:${peerId}`;
    const credential = crypto
      .createHmac('sha1', turnSecret)
      .update(username)
      .digest('base64');
    servers.push({
      urls: turnUrls,
      username,
      credential,
    });
  }
  return { iceServers: servers, expiresAtUnix };
}

/**
 * Simple in-memory sliding-window rate limiter keyed by IP or token subject.
 */
export class RateLimiter {
  constructor({ maxRequests = 120, windowMs = 60_000 } = {}) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.buckets = new Map();
  }

  allow(key) {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    let stamps = this.buckets.get(key);
    if (!stamps) {
      stamps = [];
      this.buckets.set(key, stamps);
    }
    while (stamps.length > 0 && stamps[0] < cutoff) {
      stamps.shift();
    }
    if (stamps.length >= this.maxRequests) {
      return false;
    }
    stamps.push(now);
    return true;
  }
}

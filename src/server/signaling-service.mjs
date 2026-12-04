import crypto from 'node:crypto';
import { GRPC_STATUS, GrpcError } from '../shared/grpc-web.mjs';
import {
  TokenAuthority,
  buildSignalSigningInput,
  mintIceServers,
  sha256Hex,
  timingSafeEqualStr,
  validatePeerIdentity,
  verifyPeerSignature,
} from './zta.mjs';

const MAX_BUFFERED_EVENTS = 64;
const DEFAULT_ROOM_TTL_SEC = 1800;
const MIN_ROOM_TTL_SEC = 60;
const MAX_ROOM_TTL_SEC = 7200;

function generateRoomId() {
  // 12-char readable uppercase alphanumeric room code (approx 60 bits entropy)
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(12);
  let out = '';
  for (let i = 0; i < 12; i++) {
    out += alphabet[bytes[i] % alphabet.length];
    if (i === 3 || i === 7) out += '-';
  }
  return out;
}

export class SignalingService {
  constructor({
    tokenAuthority = new TokenAuthority(),
    stunUrls = ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'],
    turnUrls = [],
    turnSecret = '',
    turnTtlSeconds = 600,
    maxPeersPerRoom = 2,
  } = {}) {
    this.tokenAuthority = tokenAuthority;
    this.stunUrls = stunUrls;
    this.turnUrls = turnUrls;
    this.turnSecret = turnSecret;
    this.turnTtlSeconds = turnTtlSeconds;
    this.maxPeersPerRoom = maxPeersPerRoom;
    this.rooms = new Map();
  }

  get activeRoomCount() {
    this.pruneExpiredRooms();
    return this.rooms.size;
  }

  pruneExpiredRooms() {
    const now = Math.floor(Date.now() / 1000);
    for (const [roomId, room] of this.rooms.entries()) {
      if (room.expiresAtUnix <= now) {
        this._teardownRoom(roomId, 'Room expired');
      }
    }
  }

  _requireClaims(authHeader, expectedRoomId) {
    const match = typeof authHeader === 'string' && authHeader.match(/^Bearer\s+(.+)$/i);
    if (!match) {
      throw new GrpcError(GRPC_STATUS.UNAUTHENTICATED, 'Missing Authorization Bearer token');
    }
    const verified = this.tokenAuthority.verify(match[1].trim());
    if (!verified.ok) {
      throw new GrpcError(GRPC_STATUS.UNAUTHENTICATED, verified.reason);
    }
    const { claims } = verified;
    if (expectedRoomId && claims.roomId !== expectedRoomId) {
      throw new GrpcError(GRPC_STATUS.PERMISSION_DENIED, 'Token not scoped to this room');
    }
    const room = this.rooms.get(claims.roomId);
    if (!room) {
      throw new GrpcError(GRPC_STATUS.NOT_FOUND, 'Room does not exist or has expired');
    }
    if (room.expiresAtUnix <= Math.floor(Date.now() / 1000)) {
      this._teardownRoom(claims.roomId, 'Room expired');
      throw new GrpcError(GRPC_STATUS.NOT_FOUND, 'Room expired');
    }
    const peerRecord = room.peers.get(claims.peerId);
    if (!peerRecord) {
      throw new GrpcError(GRPC_STATUS.PERMISSION_DENIED, 'Peer is no longer a member of this room');
    }
    return { claims, room, peerRecord };
  }

  _deliverEvent(room, targetPeerId, event) {
    const recipients = targetPeerId
      ? [room.peers.get(targetPeerId)].filter(Boolean)
      : [...room.peers.values()].filter((p) => p.identity.peerId !== event.fromPeerId);

    for (const recipient of recipients) {
      if (recipient.subscriber) {
        recipient.subscriber.push(event);
      } else {
        if (recipient.buffer.length >= MAX_BUFFERED_EVENTS) {
          recipient.buffer.shift();
        }
        recipient.buffer.push(event);
      }
    }
  }

  _teardownRoom(roomId, reason = 'Room closed') {
    const room = this.rooms.get(roomId);
    if (!room) return;
    for (const peer of room.peers.values()) {
      if (peer.pollDisconnectTimer) {
        clearTimeout(peer.pollDisconnectTimer);
        peer.pollDisconnectTimer = null;
      }
      if (peer.subscriber) {
        peer.subscriber.close(GRPC_STATUS.OK, reason);
        peer.subscriber = null;
      }
    }
    this.rooms.delete(roomId);
  }

  async createRoom(req) {
    this.pruneExpiredRooms();
    const check = await validatePeerIdentity(req.peer);
    if (!check.ok) {
      throw new GrpcError(GRPC_STATUS.INVALID_ARGUMENT, check.reason);
    }

    const ttl = Math.max(
      MIN_ROOM_TTL_SEC,
      Math.min(req.ttlSeconds || DEFAULT_ROOM_TTL_SEC, MAX_ROOM_TTL_SEC)
    );
    const roomId = generateRoomId();
    const now = Math.floor(Date.now() / 1000);
    const expiresAtUnix = now + ttl;

    const room = {
      roomId,
      hostPeerId: req.peer.peerId,
      roomPolicyHash: req.roomPolicyHash || '',
      createdAtUnix: now,
      expiresAtUnix,
      peers: new Map(),
    };
    room.peers.set(req.peer.peerId, {
      identity: req.peer,
      role: 'host',
      lastSeq: 0,
      buffer: [],
      subscriber: null,
    });
    this.rooms.set(roomId, room);

    const { token, expiresAtUnix: tokenExp } = this.tokenAuthority.issue({
      roomId,
      peerId: req.peer.peerId,
      role: 'host',
      ttlSeconds: ttl,
    });
    const { iceServers } = mintIceServers({
      peerId: req.peer.peerId,
      stunUrls: this.stunUrls,
      turnUrls: this.turnUrls,
      turnSecret: this.turnSecret,
      turnTtlSeconds: this.turnTtlSeconds,
    });

    return {
      roomId,
      peerId: req.peer.peerId,
      sessionToken: token,
      expiresAtUnix: Math.min(expiresAtUnix, tokenExp),
      iceServers,
    };
  }

  async joinRoom(req) {
    this.pruneExpiredRooms();
    const roomId = (req.roomId || '').trim().toUpperCase();
    const room = this.rooms.get(roomId);
    if (!room) {
      throw new GrpcError(GRPC_STATUS.NOT_FOUND, 'Room not found or expired');
    }

    if (room.roomPolicyHash) {
      const presentedHash = req.inviteVerifier ? sha256Hex(req.inviteVerifier) : '';
      if (!presentedHash || !timingSafeEqualStr(presentedHash, room.roomPolicyHash)) {
        throw new GrpcError(GRPC_STATUS.PERMISSION_DENIED, 'Zero-Trust invite verifier failed');
      }
    }

    const check = await validatePeerIdentity(req.peer);
    if (!check.ok) {
      throw new GrpcError(GRPC_STATUS.INVALID_ARGUMENT, check.reason);
    }

    const existing = room.peers.get(req.peer.peerId);
    if (!existing && room.peers.size >= this.maxPeersPerRoom) {
      throw new GrpcError(
        GRPC_STATUS.RESOURCE_EXHAUSTED,
        `Room is locked at capacity (${this.maxPeersPerRoom} peers)`
      );
    }

    const existingPeers = [...room.peers.values()]
      .filter((p) => p.identity.peerId !== req.peer.peerId)
      .map((p) => p.identity);

    room.peers.set(req.peer.peerId, {
      identity: req.peer,
      role: existing ? existing.role : 'guest',
      lastSeq: existing ? existing.lastSeq : 0,
      buffer: existing ? existing.buffer : [],
      subscriber: existing ? existing.subscriber : null,
    });

    const now = Math.floor(Date.now() / 1000);
    const remainingTtl = Math.max(60, room.expiresAtUnix - now);
    const { token, expiresAtUnix: tokenExp } = this.tokenAuthority.issue({
      roomId,
      peerId: req.peer.peerId,
      role: existing ? existing.role : 'guest',
      ttlSeconds: remainingTtl,
    });
    const { iceServers } = mintIceServers({
      peerId: req.peer.peerId,
      stunUrls: this.stunUrls,
      turnUrls: this.turnUrls,
      turnSecret: this.turnSecret,
      turnTtlSeconds: this.turnTtlSeconds,
    });

    // Notify existing peers that a verified peer joined
    this._deliverEvent(room, '', {
      roomId,
      fromPeerId: req.peer.peerId,
      targetPeerId: '',
      signalType: 'peer_joined',
      payloadJson: JSON.stringify({ displayName: req.peer.displayName }),
      signatureB64: '',
      seq: 0,
      nonce: '',
      serverTimeUnix: now,
      senderIdentity: req.peer,
    });

    return {
      roomId,
      peerId: req.peer.peerId,
      sessionToken: token,
      expiresAtUnix: Math.min(room.expiresAtUnix, tokenExp),
      iceServers,
      existingPeers,
    };
  }

  async sendSignal(req, authHeader) {
    const { claims, room, peerRecord } = this._requireClaims(authHeader, req.roomId);

    if (!req.signalType) {
      throw new GrpcError(GRPC_STATUS.INVALID_ARGUMENT, 'signalType is required');
    }
    if (req.seq <= peerRecord.lastSeq) {
      throw new GrpcError(
        GRPC_STATUS.FAILED_PRECONDITION,
        `Replay/stale sequence rejected (got ${req.seq}, expected > ${peerRecord.lastSeq})`
      );
    }

    const signingInput = buildSignalSigningInput({
      roomId: room.roomId,
      fromPeerId: claims.peerId,
      targetPeerId: req.targetPeerId,
      signalType: req.signalType,
      seq: req.seq,
      nonce: req.nonce,
      payloadJson: req.payloadJson,
    });

    const sigOk = await verifyPeerSignature(
      peerRecord.identity.identityPubkeyJwk,
      signingInput,
      req.signatureB64
    );
    if (!sigOk) {
      throw new GrpcError(
        GRPC_STATUS.PERMISSION_DENIED,
        'Zero-Trust ECDSA signal signature verification failed'
      );
    }
    if (req.seq <= peerRecord.lastSeq) {
      throw new GrpcError(
        GRPC_STATUS.FAILED_PRECONDITION,
        `Replay/stale sequence rejected (got ${req.seq}, expected > ${peerRecord.lastSeq})`
      );
    }

    peerRecord.lastSeq = req.seq;
    const now = Math.floor(Date.now() / 1000);
    const event = {
      roomId: room.roomId,
      fromPeerId: claims.peerId,
      targetPeerId: req.targetPeerId || '',
      signalType: req.signalType,
      payloadJson: req.payloadJson || '',
      signatureB64: req.signatureB64,
      seq: req.seq,
      nonce: req.nonce || '',
      serverTimeUnix: now,
      senderIdentity: peerRecord.identity,
    };
    this._deliverEvent(room, req.targetPeerId, event);

    return {
      accepted: true,
      serverTimeUnix: now,
    };
  }

  subscribeSignals(req, authHeader, streamSink, { poll = false, pollDisconnectMs = 25_000 } = {}) {
    const { claims, room, peerRecord } = this._requireClaims(authHeader, req.roomId);

    if (peerRecord.pollDisconnectTimer) {
      clearTimeout(peerRecord.pollDisconnectTimer);
      peerRecord.pollDisconnectTimer = null;
    }

    if (peerRecord.subscriber) {
      peerRecord.subscriber.close(GRPC_STATUS.CANCELLED, 'Superseded by newer subscription');
    }

    peerRecord.subscriber = streamSink;

    // Flush buffered events in order
    while (peerRecord.buffer.length > 0) {
      const ev = peerRecord.buffer.shift();
      streamSink.push(ev);
    }

    return (expectedPollCycle = false) => {
      if (peerRecord.subscriber === streamSink) {
        peerRecord.subscriber = null;
      }
      if (!this.rooms.has(room.roomId)) return;

      const emitPeerLeft = () => {
        if (!this.rooms.has(room.roomId)) return;
        this._deliverEvent(room, '', {
          roomId: room.roomId,
          fromPeerId: claims.peerId,
          targetPeerId: '',
          signalType: 'peer_left',
          payloadJson: JSON.stringify({ reason: 'stream_closed' }),
          signatureB64: '',
          seq: 0,
          nonce: '',
          serverTimeUnix: Math.floor(Date.now() / 1000),
          senderIdentity: peerRecord.identity,
        });
      };

      if (poll && expectedPollCycle) {
        peerRecord.pollDisconnectTimer = setTimeout(() => {
          peerRecord.pollDisconnectTimer = null;
          if (!peerRecord.subscriber) {
            emitPeerLeft();
          }
        }, pollDisconnectMs);
        peerRecord.pollDisconnectTimer.unref?.();
        return;
      }

      emitPeerLeft();
    };
  }

  refreshIceCredentials(req, authHeader) {
    const { claims } = this._requireClaims(authHeader, req.roomId);
    return mintIceServers({
      peerId: claims.peerId,
      stunUrls: this.stunUrls,
      turnUrls: this.turnUrls,
      turnSecret: this.turnSecret,
      turnTtlSeconds: this.turnTtlSeconds,
    });
  }

  closeRoom(req, authHeader) {
    const { claims, room } = this._requireClaims(authHeader, req.roomId);
    if (claims.role !== 'host') {
      throw new GrpcError(GRPC_STATUS.PERMISSION_DENIED, 'Only the room host can close the room');
    }
    this._teardownRoom(room.roomId, 'Closed by host');
    return { closed: true };
  }
}

import assert from 'node:assert/strict';
import test from 'node:test';
import {
  GRPC_STATUS,
  GrpcFrameParser,
  decodeTrailers,
  encodeGrpcFrame,
  encodeTrailers,
} from '../src/shared/grpc-web.mjs';
import { decodeMessage, encodeMessage } from '../src/shared/proto.mjs';

test('Proto3 round-trip for CreateRoomResponse with nested IceServers and int64', () => {
  const original = {
    roomId: 'ABCD-1234-WXYZ',
    peerId: 'p-1234567890abcdef',
    sessionToken: 'header.sig',
    expiresAtUnix: 1796320000,
    iceServers: [
      { urls: ['stun:stun.l.google.com:19302'], username: '', credential: '' },
      {
        urls: ['turn:turn.webgnz.local:3478?transport=udp', 'turn:turn.webgnz.local:3478?transport=tcp'],
        username: '1796320600:p-1234567890abcdef',
        credential: 'abc123base64==',
      },
    ],
  };

  const encoded = encodeMessage('CreateRoomResponse', original);
  const decoded = decodeMessage('CreateRoomResponse', encoded);

  assert.deepEqual(decoded, original);
});

test('Proto3 round-trip for SignalEvent with nested PeerIdentity', () => {
  const original = {
    roomId: 'ROOM-9999-TEST',
    fromPeerId: 'p-aaaabbbbccccdddd',
    targetPeerId: 'p-1111222233334444',
    signalType: 'offer',
    payloadJson: '{"description":{"type":"offer","sdp":"v=0..."}}',
    signatureB64: 'MEUCIQD...',
    seq: 42,
    nonce: 'deadbeef',
    serverTimeUnix: 1796320123,
    senderIdentity: {
      peerId: 'p-aaaabbbbccccdddd',
      displayName: 'Alice',
      identityPubkeyJwk: '{"kty":"EC"}',
      ecdhPubkeyJwk: '{"kty":"EC"}',
      fingerprintSha256: 'abcd'.repeat(16),
    },
  };

  const encoded = encodeMessage('SignalEvent', original);
  const decoded = decodeMessage('SignalEvent', encoded);

  assert.deepEqual(decoded, original);
});

test('GrpcFrameParser handles split frames and trailers across arbitrary chunks', () => {
  const dataFrame = encodeGrpcFrame(new Uint8Array([10, 20, 30, 40]), false);
  const trailerFrame = encodeTrailers(GRPC_STATUS.PERMISSION_DENIED, 'Invalid ECDSA signature');
  const combined = new Uint8Array(dataFrame.length + trailerFrame.length);
  combined.set(dataFrame, 0);
  combined.set(trailerFrame, dataFrame.length);

  const parser = new GrpcFrameParser();
  const parsed = [];
  // Feed 2 bytes at a time to stress incremental framing
  for (let i = 0; i < combined.length; i += 2) {
    parsed.push(...parser.push(combined.subarray(i, i + 2)));
  }

  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].isTrailer, false);
  assert.deepEqual(Array.from(parsed[0].data), [10, 20, 30, 40]);

  assert.equal(parsed[1].isTrailer, true);
  const trailers = decodeTrailers(parsed[1].data);
  assert.equal(trailers.status, GRPC_STATUS.PERMISSION_DENIED);
  assert.equal(trailers.message, 'Invalid ECDSA signature');
});

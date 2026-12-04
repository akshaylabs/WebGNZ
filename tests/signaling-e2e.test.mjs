import assert from 'node:assert/strict';
import crypto, { webcrypto } from 'node:crypto';
import test from 'node:test';
import { createWebGnzServer } from '../src/server/index.mjs';
import { buildSignalSigningInput, sha256Hex } from '../src/server/zta.mjs';
import {
  GRPC_STATUS,
  GRPC_WEB_CONTENT_TYPE,
  GrpcFrameParser,
  decodeTrailers,
  encodeGrpcFrame,
} from '../src/shared/grpc-web.mjs';
import { decodeMessage, encodeMessage } from '../src/shared/proto.mjs';

const subtle = webcrypto.subtle;
const textEncoder = new TextEncoder();

async function makeTestPeer(displayName) {
  const [idPair, ecdhPair] = await Promise.all([
    subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']),
    subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']),
  ]);
  const [idJwk, ecdhJwk] = await Promise.all([
    subtle.exportKey('jwk', idPair.publicKey),
    subtle.exportKey('jwk', ecdhPair.publicKey),
  ]);
  const identityPubkeyJwk = JSON.stringify({
    crv: idJwk.crv,
    kty: idJwk.kty,
    x: idJwk.x,
    y: idJwk.y,
  });
  const ecdhPubkeyJwk = JSON.stringify({
    crv: ecdhJwk.crv,
    kty: ecdhJwk.kty,
    x: ecdhJwk.x,
    y: ecdhJwk.y,
  });
  const fingerprintSha256 = sha256Hex(identityPubkeyJwk);
  return {
    identity: {
      peerId: `p-${fingerprintSha256.slice(0, 16)}`,
      displayName,
      identityPubkeyJwk,
      ecdhPubkeyJwk,
      fingerprintSha256,
    },
    privateKey: idPair.privateKey,
  };
}

async function grpcUnary(baseUrl, method, reqSchema, resSchema, reqObj, token = '') {
  const headers = { 'Content-Type': GRPC_WEB_CONTENT_TYPE };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${baseUrl}/webgnz.signaling.v1.SignalingService/${method}`, {
    method: 'POST',
    headers,
    body: encodeGrpcFrame(encodeMessage(reqSchema, reqObj), false),
  });
  const raw = new Uint8Array(await res.arrayBuffer());
  const frames = new GrpcFrameParser().push(raw);
  let body = null;
  let trailers = { status: GRPC_STATUS.OK, message: '' };
  for (const f of frames) {
    if (f.isTrailer) trailers = decodeTrailers(f.data);
    else body = decodeMessage(resSchema, f.data);
  }
  return { trailers, body };
}

test('End-to-end gRPC-Web signaling, TURN credential minting, and ZTA enforcement', async (t) => {
  const turnSecret = 'unit-test-turn-secret';
  const { server } = createWebGnzServer({
    tokenSecret: 'unit-test-zta-secret',
    stunUrls: ['stun:localhost:3478'],
    turnUrls: ['turn:localhost:3478?transport=udp'],
    turnSecret,
    turnTtlSeconds: 600,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections?.();
    server.close();
  });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  // Health & static UI smoke checks
  const healthRes = await fetch(`${baseUrl}/healthz`);
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.status, 'ok');

  const indexRes = await fetch(`${baseUrl}/`);
  assert.equal(indexRes.status, 200);
  assert.match(await indexRes.text(), /WebGNZ/);

  const alice = await makeTestPeer('Alice');
  const bob = await makeTestPeer('Bob');
  const mallory = await makeTestPeer('Mallory');
  const inviteSecret = 'super-secret-invite-code';
  const roomPolicyHash = sha256Hex(inviteSecret);

  // 1. Alice creates room
  const createRes = await grpcUnary(
    baseUrl,
    'CreateRoom',
    'CreateRoomRequest',
    'CreateRoomResponse',
    { peer: alice.identity, roomPolicyHash, ttlSeconds: 300 }
  );
  assert.equal(createRes.trailers.status, GRPC_STATUS.OK);
  const roomId = createRes.body.roomId;
  assert.ok(roomId.length >= 12);
  assert.equal(createRes.body.iceServers.length, 2);

  // Verify coturn HMAC-SHA1 credential on TURN server entry
  const turnIce = createRes.body.iceServers[1];
  const expectedCred = crypto.createHmac('sha1', turnSecret).update(turnIce.username).digest('base64');
  assert.equal(turnIce.credential, expectedCred);

  // 2. ZTA: Bob fails with wrong invite secret
  const badJoin = await grpcUnary(baseUrl, 'JoinRoom', 'JoinRoomRequest', 'JoinRoomResponse', {
    roomId,
    inviteVerifier: 'wrong-secret',
    peer: bob.identity,
  });
  assert.equal(badJoin.trailers.status, GRPC_STATUS.PERMISSION_DENIED);

  // 3. Alice opens SubscribeSignals stream before Bob joins
  const aliceStreamAbort = new AbortController();
  const aliceEvents = [];
  const aliceStreamRes = await fetch(`${baseUrl}/webgnz.signaling.v1.SignalingService/SubscribeSignals`, {
    method: 'POST',
    headers: {
      'Content-Type': GRPC_WEB_CONTENT_TYPE,
      Authorization: `Bearer ${createRes.body.sessionToken}`,
    },
    body: encodeGrpcFrame(encodeMessage('SubscribeSignalsRequest', { roomId }), false),
    signal: aliceStreamAbort.signal,
  });
  assert.equal(aliceStreamRes.status, 200);

  const reader = aliceStreamRes.body.getReader();
  const parser = new GrpcFrameParser();
  const readLoop = (async () => {
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        for (const f of parser.push(value)) {
          if (!f.isTrailer) {
            aliceEvents.push(decodeMessage('SignalEvent', f.data));
          }
        }
      }
    } catch {
      // Aborted at end of test
    }
  })();

  // 4. Bob joins with valid invite secret
  const bobJoin = await grpcUnary(baseUrl, 'JoinRoom', 'JoinRoomRequest', 'JoinRoomResponse', {
    roomId,
    inviteVerifier: inviteSecret,
    peer: bob.identity,
  });
  assert.equal(bobJoin.trailers.status, GRPC_STATUS.OK);
  assert.equal(bobJoin.body.existingPeers.length, 1);
  assert.equal(bobJoin.body.existingPeers[0].peerId, alice.identity.peerId);

  // 5. Mallory rejected because room capacity is 2
  const malloryJoin = await grpcUnary(baseUrl, 'JoinRoom', 'JoinRoomRequest', 'JoinRoomResponse', {
    roomId,
    inviteVerifier: inviteSecret,
    peer: mallory.identity,
  });
  assert.equal(malloryJoin.trailers.status, GRPC_STATUS.RESOURCE_EXHAUSTED);

  // 6. Bob sends ECDSA-signed SDP offer to Alice
  const payloadJson = JSON.stringify({ description: { type: 'offer', sdp: 'v=0\r\n' } });
  const signingInput = buildSignalSigningInput({
    roomId,
    fromPeerId: bob.identity.peerId,
    targetPeerId: alice.identity.peerId,
    signalType: 'offer',
    seq: 1,
    nonce: 'nonce-1',
    payloadJson,
  });
  const sigBuf = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    bob.privateKey,
    textEncoder.encode(signingInput)
  );
  const signatureB64 = Buffer.from(sigBuf).toString('base64');

  const sendOk = await grpcUnary(
    baseUrl,
    'SendSignal',
    'SendSignalRequest',
    'SendSignalResponse',
    {
      roomId,
      targetPeerId: alice.identity.peerId,
      signalType: 'offer',
      payloadJson,
      signatureB64,
      seq: 1,
      nonce: 'nonce-1',
    },
    bobJoin.body.sessionToken
  );
  assert.equal(sendOk.trailers.status, GRPC_STATUS.OK);
  assert.equal(sendOk.body.accepted, true);

  // 7. ZTA anti-replay rejects seq <= 1
  const replayRes = await grpcUnary(
    baseUrl,
    'SendSignal',
    'SendSignalRequest',
    'SendSignalResponse',
    {
      roomId,
      targetPeerId: alice.identity.peerId,
      signalType: 'offer',
      payloadJson,
      signatureB64,
      seq: 1,
      nonce: 'nonce-1',
    },
    bobJoin.body.sessionToken
  );
  assert.equal(replayRes.trailers.status, GRPC_STATUS.FAILED_PRECONDITION);

  // 8. ZTA rejects forged/tampered ECDSA signature
  const forgedRes = await grpcUnary(
    baseUrl,
    'SendSignal',
    'SendSignalRequest',
    'SendSignalResponse',
    {
      roomId,
      targetPeerId: alice.identity.peerId,
      signalType: 'offer',
      payloadJson: '{"tampered":true}',
      signatureB64,
      seq: 2,
      nonce: 'nonce-2',
    },
    bobJoin.body.sessionToken
  );
  assert.equal(forgedRes.trailers.status, GRPC_STATUS.PERMISSION_DENIED);

  // Wait briefly for Alice's stream to receive peer_joined + offer
  for (let i = 0; i < 20 && aliceEvents.length < 2; i++) {
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.equal(aliceEvents.length, 2);
  assert.equal(aliceEvents[0].signalType, 'peer_joined');
  assert.equal(aliceEvents[1].signalType, 'offer');
  assert.equal(aliceEvents[1].fromPeerId, bob.identity.peerId);
  assert.equal(aliceEvents[1].payloadJson, payloadJson);

  // 9. Guest cannot close host's room
  const guestClose = await grpcUnary(
    baseUrl,
    'CloseRoom',
    'CloseRoomRequest',
    'CloseRoomResponse',
    { roomId },
    bobJoin.body.sessionToken
  );
  assert.equal(guestClose.trailers.status, GRPC_STATUS.PERMISSION_DENIED);

  // 10. Host closes room cleanly
  const hostClose = await grpcUnary(
    baseUrl,
    'CloseRoom',
    'CloseRoomRequest',
    'CloseRoomResponse',
    { roomId },
    createRes.body.sessionToken
  );
  assert.equal(hostClose.trailers.status, GRPC_STATUS.OK);
  assert.equal(hostClose.body.closed, true);

  aliceStreamAbort.abort();
  await readLoop;
});

test('Proxy-safe long-poll SubscribeSignals mode delivers buffered and live events cleanly', async (t) => {
  const { server } = createWebGnzServer({
    tokenSecret: 'unit-test-poll-secret',
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections?.();
    server.close();
  });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const alice = await makeTestPeer('Alice-Poll');
  const bob = await makeTestPeer('Bob-Poll');
  const inviteSecret = 'poll-secret-123';

  const createRes = await grpcUnary(baseUrl, 'CreateRoom', 'CreateRoomRequest', 'CreateRoomResponse', {
    peer: alice.identity,
    roomPolicyHash: sha256Hex(inviteSecret),
    ttlSeconds: 300,
  });
  assert.equal(createRes.trailers.status, GRPC_STATUS.OK);
  const roomId = createRes.body.roomId;

  const pollOnce = async (token, waitMs) => {
    const res = await fetch(`${baseUrl}/webgnz.signaling.v1.SignalingService/SubscribeSignals`, {
      method: 'POST',
      headers: {
        'Content-Type': GRPC_WEB_CONTENT_TYPE,
        'X-Grpc-Web-Mode': 'poll',
        'X-Grpc-Web-Poll-Wait': String(waitMs),
        Authorization: `Bearer ${token}`,
      },
      body: encodeGrpcFrame(encodeMessage('SubscribeSignalsRequest', { roomId }), false),
    });
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('content-length'));
    const raw = new Uint8Array(await res.arrayBuffer());
    const frames = new GrpcFrameParser().push(raw);
    const events = [];
    let trailer = null;
    for (const f of frames) {
      if (f.isTrailer) trailer = decodeTrailers(f.data);
      else events.push(decodeMessage('SignalEvent', f.data));
    }
    return { events, trailer };
  };

  // 1. Immediate poll handshake (wait = 0)
  const initPoll = await pollOnce(createRes.body.sessionToken, 0);
  assert.equal(initPoll.events.length, 0);
  assert.equal(initPoll.trailer?.status, GRPC_STATUS.OK);
  assert.equal(initPoll.trailer?.message, 'poll_init');

  // 2. Short idle poll timeout returns cleanly without closing room or emitting peer_left
  const idlePoll = await pollOnce(createRes.body.sessionToken, 60);
  assert.equal(idlePoll.events.length, 0);
  assert.equal(idlePoll.trailer?.status, GRPC_STATUS.OK);
  assert.equal(idlePoll.trailer?.message, 'poll_timeout');

  // 3. Pending poll wakes immediately when Bob joins
  const waitingPollPromise = pollOnce(createRes.body.sessionToken, 3000);
  await new Promise((r) => setTimeout(r, 30));
  const bobJoin = await grpcUnary(baseUrl, 'JoinRoom', 'JoinRoomRequest', 'JoinRoomResponse', {
    roomId,
    inviteVerifier: inviteSecret,
    peer: bob.identity,
  });
  assert.equal(bobJoin.trailers.status, GRPC_STATUS.OK);

  const liveBatch = await waitingPollPromise;
  assert.equal(liveBatch.trailer?.status, GRPC_STATUS.OK);
  assert.equal(liveBatch.trailer?.message, 'poll_batch');
  assert.equal(liveBatch.events.length, 1);
  assert.equal(liveBatch.events[0].signalType, 'peer_joined');
  assert.equal(liveBatch.events[0].fromPeerId, bob.identity.peerId);

  // 4. Concurrent SendSignal calls must never let peerRecord.lastSeq regress or deliver out of order
  const aliceEvents = [];
  const signCandidate = async (seq) => {
    const payloadJson = JSON.stringify({ seq });
    const nonce = `n-${seq}`;
    const signingInput = buildSignalSigningInput({
      roomId,
      fromPeerId: bob.identity.peerId,
      targetPeerId: alice.identity.peerId,
      signalType: 'ice_candidate',
      seq,
      nonce,
      payloadJson,
    });
    const sigBuf = await subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      bob.privateKey,
      textEncoder.encode(signingInput)
    );
    return {
      roomId,
      targetPeerId: alice.identity.peerId,
      signalType: 'ice_candidate',
      payloadJson,
      signatureB64: Buffer.from(sigBuf).toString('base64'),
      seq,
      nonce,
    };
  };

  const [req1, req2] = await Promise.all([signCandidate(1), signCandidate(2)]);
  await Promise.all([
    grpcUnary(baseUrl, 'SendSignal', 'SendSignalRequest', 'SendSignalResponse', req1, bobJoin.body.sessionToken),
    grpcUnary(baseUrl, 'SendSignal', 'SendSignalRequest', 'SendSignalResponse', req2, bobJoin.body.sessionToken),
  ]);

  const batch = await pollOnce(createRes.body.sessionToken, 50);
  aliceEvents.push(...batch.events);
  for (let i = 1; i < aliceEvents.length; i++) {
    assert.ok(
      aliceEvents[i].seq > aliceEvents[i - 1].seq,
      `Expected monotonic seq delivery, got ${aliceEvents[i - 1].seq} then ${aliceEvents[i].seq}`
    );
  }
});

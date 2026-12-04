import {
  decryptChunk,
  derivePeerSharedSecrets,
  encryptChunk,
  fromHex,
  randomHex,
  signSignal,
  toHex,
  verifySignalEvent,
} from './zta-crypto.mjs';

const CHUNK_SIZE = 64 * 1024; // 64 KiB
const HIGH_WATER_MARK = 512 * 1024; // 512 KiB
const LOW_WATER_MARK = 128 * 1024;

/**
 * Binary frame layout inside RTCDataChannel:
 * [16 bytes fileId][4 bytes uint32BE chunkIndex][12 bytes IV][AES-GCM ciphertext+tag]
 */
function packBinaryChunkFrame(fileIdHex, chunkIndex, iv, ciphertext) {
  const fileIdBytes = fromHex(fileIdHex);
  const frame = new Uint8Array(16 + 4 + 12 + ciphertext.length);
  frame.set(fileIdBytes, 0);
  const view = new DataView(frame.buffer);
  view.setUint32(16, chunkIndex, false);
  frame.set(iv, 20);
  frame.set(ciphertext, 32);
  return frame;
}

function unpackBinaryChunkFrame(buffer) {
  const frame = new Uint8Array(buffer);
  if (frame.length < 33) {
    throw new Error('Truncated encrypted chunk frame');
  }
  const fileIdHex = toHex(frame.subarray(0, 16));
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const chunkIndex = view.getUint32(16, false);
  const iv = frame.subarray(20, 32);
  const ciphertext = frame.subarray(32);
  return { fileIdHex, chunkIndex, iv, ciphertext };
}

export class WebGnzPeerEngine {
  constructor({
    grpcClient,
    sessionKeys,
    roomId,
    sessionToken,
    iceServers,
    onLog,
    onPeerState,
    onIceTelemetry,
    onTransferUpdate,
    onIncomingOffer,
  }) {
    this.grpc = grpcClient;
    this.keys = sessionKeys;
    this.roomId = roomId;
    this.sessionToken = sessionToken;
    this.iceServers = iceServers;

    this.onLog = onLog || (() => {});
    this.onPeerState = onPeerState || (() => {});
    this.onIceTelemetry = onIceTelemetry || (() => {});
    this.onTransferUpdate = onTransferUpdate || (() => {});
    this.onIncomingOffer = onIncomingOffer || (() => {});

    this.seq = 0;
    this.remoteSeqs = new Map();
    this.remotePeer = null;
    this.sharedFileKey = null;
    this.sasCode = '';
    this.peerVerified = false;

    this.pc = null;
    this.dc = null;
    this.makingOffer = false;
    this.ignoreOffer = false;
    this.polite = false;
    this.statsTimer = null;
    this.streamAbort = new AbortController();
    this._sendQueue = Promise.resolve();

    this.outgoingTransfers = new Map();
    this.incomingTransfers = new Map();
  }

  async start(existingPeers = []) {
    await this.grpc.subscribeSignals(this.roomId, this.sessionToken, {
      signal: this.streamAbort.signal,
      onEvent: (ev) => this._handleSignalEvent(ev),
      onError: (err) => this.onLog('error', `gRPC stream error: ${err.message}`),
      onClose: (t) => this.onLog('info', `gRPC signal stream closed (${t.message || 'OK'})`),
    });
    this.onLog('zta', 'Subscribed to gRPC-Web SignalEvent stream');

    if (existingPeers.length > 0) {
      await this._bindRemotePeer(existingPeers[0], true);
    }
  }

  _sendSignedSignal(targetPeerId, signalType, payloadObj) {
    const task = async () => {
      this.seq += 1;
      const seq = this.seq;
      const nonce = randomHex(12);
      const payloadJson = JSON.stringify(payloadObj);
      const signatureB64 = await signSignal(this.keys.identityPrivateKey, {
        roomId: this.roomId,
        fromPeerId: this.keys.identity.peerId,
        targetPeerId: targetPeerId || '',
        signalType,
        seq,
        nonce,
        payloadJson,
      });
      await this.grpc.sendSignal(
        {
          roomId: this.roomId,
          targetPeerId: targetPeerId || '',
          signalType,
          payloadJson,
          signatureB64,
          seq,
          nonce,
        },
        this.sessionToken
      );
    };
    const result = this._sendQueue.then(task, task);
    this._sendQueue = result.catch(() => {});
    return result;
  }

  async _bindRemotePeer(peerIdentity, isJoiner) {
    if (this.remotePeer?.peerId === peerIdentity.peerId) return;
    this.remotePeer = peerIdentity;
    this.peerVerified = false;

    // Lexicographical role for WebRTC Perfect Negotiation
    this.polite = this.keys.identity.peerId < peerIdentity.peerId;

    const { fileKey, sasCode } = await derivePeerSharedSecrets(
      this.keys.ecdhPrivateKey,
      peerIdentity,
      this.keys.identity.fingerprintSha256
    );
    this.sharedFileKey = fileKey;
    this.sasCode = sasCode;

    this.onLog(
      'zta',
      `ECDH + HKDF-SHA256 derived E2E file key with ${peerIdentity.displayName} (SAS: ${sasCode})`
    );

    this._initPeerConnection(isJoiner);
    this._emitPeerState();
  }

  _initPeerConnection(createChannel) {
    if (this.pc) {
      this.pc.close();
    }
    const pc = new RTCPeerConnection({
      iceServers: this.iceServers,
      iceCandidatePoolSize: 4,
    });
    this.pc = pc;

    if (createChannel) {
      const dc = pc.createDataChannel('webgnz-file-v1', { ordered: true });
      this._attachDataChannel(dc);
    } else {
      pc.ondatachannel = (ev) => {
        this._attachDataChannel(ev.channel);
      };
    }

    pc.onnegotiationneeded = async () => {
      try {
        this.makingOffer = true;
        await pc.setLocalDescription();
        await this._sendSignedSignal(this.remotePeer.peerId, 'offer', {
          description: pc.localDescription,
        });
        this.onLog('grpc', 'Sent ECDSA-signed SDP Offer via gRPC');
      } catch (err) {
        this.onLog('error', `Negotiation failed: ${err.message}`);
      } finally {
        this.makingOffer = false;
      }
    };

    pc.onicecandidate = async ({ candidate }) => {
      if (!candidate || !this.remotePeer) return;
      try {
        await this._sendSignedSignal(this.remotePeer.peerId, 'ice_candidate', {
          candidate,
        });
      } catch (err) {
        this.onLog('error', `Failed sending ICE candidate: ${err.message}`);
      }
    };

    pc.oniceconnectionstatechange = () => {
      this.onLog('nat', `ICE state: ${pc.iceConnectionState}`);
      this._collectIceStats();
      this._emitPeerState();
    };

    pc.onconnectionstatechange = () => {
      this.onLog('rtc', `WebRTC connection state: ${pc.connectionState}`);
      this._collectIceStats();
      this._emitPeerState();
    };

    clearInterval(this.statsTimer);
    this.statsTimer = setInterval(() => this._collectIceStats(), 2000);
  }

  _attachDataChannel(dc) {
    this.dc = dc;
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = LOW_WATER_MARK;

    dc.onopen = () => {
      this.onLog('rtc', 'RTCDataChannel open (DTLS + application AES-256-GCM ready)');
      this._collectIceStats();
      this._emitPeerState();
    };

    dc.onclose = () => {
      this.onLog('rtc', 'RTCDataChannel closed');
      this._emitPeerState();
    };

    dc.onmessage = async (ev) => {
      if (typeof ev.data === 'string') {
        await this._handleControlMessage(JSON.parse(ev.data));
      } else {
        await this._handleEncryptedChunk(ev.data);
      }
    };
  }

  async _handleSignalEvent(ev) {
    const verified = await verifySignalEvent(ev);
    if (!verified.ok) {
      this.onLog('error', `ZTA REJECTED signal (${ev.signalType}): ${verified.reason}`);
      return;
    }

    if (ev.signalType === 'peer_joined') {
      this.onLog('zta', `Peer joined room: ${ev.senderIdentity.displayName}`);
      await this._bindRemotePeer(ev.senderIdentity, false);
      return;
    }

    if (ev.signalType === 'peer_left') {
      this.onLog('info', `Peer disconnected from signaling stream (${ev.fromPeerId})`);
      return;
    }

    // Anti-replay monotonic check per remote peer
    const lastSeq = this.remoteSeqs.get(ev.fromPeerId) || 0;
    if (ev.seq <= lastSeq) {
      this.onLog('error', `ZTA REJECTED replayed signal seq ${ev.seq} <= ${lastSeq}`);
      return;
    }
    this.remoteSeqs.set(ev.fromPeerId, ev.seq);

    if (!this.remotePeer && ev.senderIdentity) {
      await this._bindRemotePeer(ev.senderIdentity, false);
    }

    const data = JSON.parse(ev.payloadJson || '{}');
    if ((ev.signalType === 'offer' || ev.signalType === 'answer') && data.description) {
      const desc = data.description;
      const offerCollision =
        desc.type === 'offer' && (this.makingOffer || this.pc.signalingState !== 'stable');
      this.ignoreOffer = !this.polite && offerCollision;
      if (this.ignoreOffer) {
        this.onLog('rtc', 'Ignored colliding SDP offer (impolite peer)');
        return;
      }
      await this.pc.setRemoteDescription(desc);
      if (desc.type === 'offer') {
        await this.pc.setLocalDescription();
        await this._sendSignedSignal(this.remotePeer.peerId, 'answer', {
          description: this.pc.localDescription,
        });
        this.onLog('grpc', 'Verified SDP Offer & sent signed SDP Answer');
      } else {
        this.onLog('grpc', 'Verified & applied SDP Answer');
      }
    } else if (ev.signalType === 'ice_candidate' && data.candidate) {
      try {
        await this.pc.addIceCandidate(data.candidate);
      } catch (err) {
        if (!this.ignoreOffer) {
          this.onLog('error', `ICE add error: ${err.message}`);
        }
      }
    }
  }

  async _collectIceStats() {
    if (!this.pc) return;
    try {
      const stats = await this.pc.getStats();
      const localTypes = new Set();
      const remoteTypes = new Set();
      const localCandidates = new Map();
      const remoteCandidates = new Map();
      let selectedPair = null;

      for (const report of stats.values()) {
        if (report.type === 'local-candidate') {
          localTypes.add(report.candidateType);
          localCandidates.set(report.id, report);
        } else if (report.type === 'remote-candidate') {
          remoteTypes.add(report.candidateType);
          remoteCandidates.set(report.id, report);
        } else if (report.type === 'candidate-pair' && report.nominated && report.state === 'succeeded') {
          selectedPair = report;
        }
      }

      let pathSummary = 'Negotiating...';
      let rttMs = null;
      if (selectedPair) {
        const lc = localCandidates.get(selectedPair.localCandidateId);
        const rc = remoteCandidates.get(selectedPair.remoteCandidateId);
        const lType = lc?.candidateType || '?';
        const rType = rc?.candidateType || '?';
        if (lType === 'relay' || rType === 'relay') {
          pathSummary = `TURN Relayed (${lType} <-> ${rType})`;
        } else if (lType === 'srflx' || rType === 'srflx' || lType === 'prflx' || rType === 'prflx') {
          pathSummary = `STUN NAT Hole-Punched (${lType} <-> ${rType})`;
        } else {
          pathSummary = `Direct Host (${lType} <-> ${rType})`;
        }
        if (typeof selectedPair.currentRoundTripTime === 'number') {
          rttMs = Math.round(selectedPair.currentRoundTripTime * 1000);
        }
      }

      this.onIceTelemetry({
        iceConnectionState: this.pc.iceConnectionState,
        connectionState: this.pc.connectionState,
        localCandidateTypes: [...localTypes],
        remoteCandidateTypes: [...remoteTypes],
        pathSummary,
        rttMs,
      });
    } catch {
      // Ignore stats collection error during teardown
    }
  }

  setPeerVerified(verified) {
    this.peerVerified = Boolean(verified);
    this.onLog(
      'zta',
      this.peerVerified
        ? `Explicitly trusted peer ${this.remotePeer?.displayName} (SAS ${this.sasCode})`
        : 'Revoked explicit peer trust (transfers locked)'
    );
    this._emitPeerState();
  }

  _emitPeerState() {
    this.onPeerState({
      remotePeer: this.remotePeer,
      sasCode: this.sasCode,
      peerVerified: this.peerVerified,
      dataChannelOpen: this.dc?.readyState === 'open',
      connectionState: this.pc?.connectionState || 'idle',
    });
  }

  async sendFile(file) {
    if (!this.peerVerified) {
      throw new Error('Zero-Trust policy: verify the peer SAS code before sending files');
    }
    if (!this.dc || this.dc.readyState !== 'open') {
      throw new Error('RTCDataChannel is not open yet');
    }

    const fileId = randomHex(16);
    const totalChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
    const fileBuf = await file.arrayBuffer();
    const digest = await crypto.subtle.digest('SHA-256', fileBuf);
    const fileSha256 = toHex(digest);

    const state = {
      id: fileId,
      direction: 'outgoing',
      name: file.name,
      size: file.size,
      totalChunks,
      completedChunks: 0,
      bytesTransferred: 0,
      status: 'awaiting_approval',
      sha256: fileSha256,
      buffer: fileBuf,
      startedAt: 0,
    };
    this.outgoingTransfers.set(fileId, state);
    this.onTransferUpdate({ ...state });

    this.dc.send(
      JSON.stringify({
        type: 'file_offer',
        fileId,
        name: file.name,
        size: file.size,
        mimeType: file.type || 'application/octet-stream',
        totalChunks,
        chunkSize: CHUNK_SIZE,
        fileSha256,
      })
    );
    this.onLog('rtc', `Sent E2E file offer "${file.name}" (${totalChunks} chunks)`);
  }

  acceptIncomingFile(fileId) {
    const tr = this.incomingTransfers.get(fileId);
    if (!tr || !this.dc || this.dc.readyState !== 'open') return;
    tr.status = 'receiving';
    tr.startedAt = performance.now();
    this.onTransferUpdate({ ...tr });
    this.dc.send(JSON.stringify({ type: 'file_accept', fileId }));
    this.onLog('zta', `Approved incoming file "${tr.name}"`);
  }

  rejectIncomingFile(fileId) {
    const tr = this.incomingTransfers.get(fileId);
    if (!tr) return;
    tr.status = 'rejected';
    this.onTransferUpdate({ ...tr });
    this.incomingTransfers.delete(fileId);
    if (this.dc?.readyState === 'open') {
      this.dc.send(JSON.stringify({ type: 'file_reject', fileId, reason: 'Declined by recipient' }));
    }
    this.onLog('zta', `Rejected incoming file "${tr.name}"`);
  }

  async _handleControlMessage(msg) {
    if (msg.type === 'file_offer') {
      const tr = {
        id: msg.fileId,
        direction: 'incoming',
        name: msg.name,
        size: msg.size,
        mimeType: msg.mimeType || 'application/octet-stream',
        totalChunks: msg.totalChunks,
        completedChunks: 0,
        bytesTransferred: 0,
        status: 'pending_approval',
        sha256: msg.fileSha256,
        chunks: new Array(msg.totalChunks),
        startedAt: 0,
      };
      this.incomingTransfers.set(msg.fileId, tr);
      this.onTransferUpdate({ ...tr });
      this.onIncomingOffer({ ...tr });
      this.onLog('zta', `Incoming file offer "${msg.name}" awaiting explicit ZTA approval`);
    } else if (msg.type === 'file_accept') {
      const tr = this.outgoingTransfers.get(msg.fileId);
      if (tr) {
        await this._pumpOutgoingFile(tr);
      }
    } else if (msg.type === 'file_reject') {
      const tr = this.outgoingTransfers.get(msg.fileId);
      if (tr) {
        tr.status = 'rejected';
        this.onTransferUpdate({ ...tr });
        this.onLog('info', `Peer declined "${tr.name}"`);
      }
    } else if (msg.type === 'file_complete') {
      const tr = this.incomingTransfers.get(msg.fileId);
      if (tr) {
        await this._finalizeIncomingFile(tr);
      }
    }
  }

  async _waitForLowBuffer() {
    if (!this.dc || this.dc.bufferedAmount <= HIGH_WATER_MARK) return;
    await new Promise((resolve) => {
      const onLow = () => {
        this.dc.removeEventListener('bufferedamountlow', onLow);
        resolve();
      };
      this.dc.addEventListener('bufferedamountlow', onLow);
    });
  }

  async _pumpOutgoingFile(tr) {
    tr.status = 'sending';
    tr.startedAt = performance.now();
    this.onTransferUpdate({ ...tr });

    const bytes = new Uint8Array(tr.buffer);
    for (let idx = 0; idx < tr.totalChunks; idx++) {
      if (!this.dc || this.dc.readyState !== 'open') {
        tr.status = 'failed';
        this.onTransferUpdate({ ...tr });
        return;
      }
      await this._waitForLowBuffer();
      const start = idx * CHUNK_SIZE;
      const slice = bytes.subarray(start, Math.min(start + CHUNK_SIZE, bytes.length));
      const { iv, ciphertext } = await encryptChunk(this.sharedFileKey, tr.id, idx, slice);
      const frame = packBinaryChunkFrame(tr.id, idx, iv, ciphertext);
      this.dc.send(frame);

      tr.completedChunks = idx + 1;
      tr.bytesTransferred += slice.length;
      if (idx % 8 === 0 || idx === tr.totalChunks - 1) {
        this.onTransferUpdate({ ...tr });
      }
    }

    this.dc.send(JSON.stringify({ type: 'file_complete', fileId: tr.id, fileSha256: tr.sha256 }));
    tr.status = 'completed';
    tr.buffer = null;
    this.onTransferUpdate({ ...tr });
    this.onLog('rtc', `Completed encrypted transfer "${tr.name}"`);
  }

  async _handleEncryptedChunk(arrayBuffer) {
    if (!this.peerVerified) {
      this.onLog('error', 'ZTA dropped binary chunk: peer not verified');
      return;
    }
    const { fileIdHex, chunkIndex, iv, ciphertext } = unpackBinaryChunkFrame(arrayBuffer);
    const tr = this.incomingTransfers.get(fileIdHex);
    if (!tr || tr.status !== 'receiving') {
      this.onLog('error', `ZTA dropped unauthorized chunk for file ${fileIdHex}`);
      return;
    }

    const plain = await decryptChunk(this.sharedFileKey, fileIdHex, chunkIndex, iv, ciphertext);
    tr.chunks[chunkIndex] = plain;
    tr.completedChunks += 1;
    tr.bytesTransferred += plain.length;

    if (tr.completedChunks % 8 === 0 || tr.completedChunks === tr.totalChunks) {
      this.onTransferUpdate({ ...tr });
    }
  }

  async _finalizeIncomingFile(tr) {
    const blob = new Blob(tr.chunks, { type: tr.mimeType });
    const buf = await blob.arrayBuffer();
    const digest = toHex(await crypto.subtle.digest('SHA-256', buf));
    if (digest !== tr.sha256) {
      tr.status = 'integrity_failed';
      this.onTransferUpdate({ ...tr });
      this.onLog('error', `SHA-256 mismatch for "${tr.name}"!`);
      return;
    }

    tr.status = 'completed';
    tr.downloadUrl = URL.createObjectURL(blob);
    tr.chunks = null;
    this.onTransferUpdate({ ...tr });
    this.onLog('zta', `Verified SHA-256 (${digest.slice(0, 12)}…) & decrypted "${tr.name}"`);
  }

  async refreshIce() {
    const res = await this.grpc.refreshIceCredentials({ roomId: this.roomId }, this.sessionToken);
    this.iceServers = res.iceServers;
    if (this.pc) {
      this.pc.setConfiguration({ iceServers: this.iceServers });
    }
    this.onLog('nat', 'Refreshed ephemeral STUN/TURN ICE credentials via gRPC');
  }

  destroy() {
    clearInterval(this.statsTimer);
    this.streamAbort.abort();
    if (this.dc) this.dc.close();
    if (this.pc) this.pc.close();
    for (const tr of this.incomingTransfers.values()) {
      if (tr.downloadUrl) URL.revokeObjectURL(tr.downloadUrl);
    }
  }
}

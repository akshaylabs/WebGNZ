/**
 * Shared Proto3 binary wire codec matching proto/signaling.proto 1:1.
 * Works identically in Node.js (>=20) and modern browsers with zero dependencies.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const WIRE_VARINT = 0;
const WIRE_FIXED64 = 1;
const WIRE_LENGTH_DELIMITED = 2;
const WIRE_FIXED32 = 5;

function writeVarint(out, value) {
  let v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) {
    // Two's complement 64-bit for negative signed proto ints
    v = BigInt.asUintN(64, v);
  }
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
}

function readVarint(buf, state) {
  let result = 0n;
  let shift = 0n;
  while (state.offset < buf.length) {
    const byte = buf[state.offset++];
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return result;
    }
    shift += 7n;
    if (shift > 63n) {
      throw new Error('Malformed protobuf varint (exceeds 64 bits)');
    }
  }
  throw new Error('Truncated protobuf varint');
}

function writeTag(out, fieldNumber, wireType) {
  writeVarint(out, (fieldNumber << 3) | wireType);
}

function writeBytes(out, fieldNumber, bytes) {
  writeTag(out, fieldNumber, WIRE_LENGTH_DELIMITED);
  writeVarint(out, bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out.push(bytes[i]);
  }
}

function skipField(buf, state, wireType) {
  switch (wireType) {
    case WIRE_VARINT:
      readVarint(buf, state);
      break;
    case WIRE_FIXED64:
      state.offset += 8;
      break;
    case WIRE_LENGTH_DELIMITED: {
      const len = Number(readVarint(buf, state));
      state.offset += len;
      break;
    }
    case WIRE_FIXED32:
      state.offset += 4;
      break;
    default:
      throw new Error(`Unsupported protobuf wire type: ${wireType}`);
  }
  if (state.offset > buf.length) {
    throw new Error('Truncated protobuf field');
  }
}

/**
 * Schema registry matching proto/signaling.proto field numbers.
 */
export const SCHEMAS = {
  IceServer: {
    1: { name: 'urls', type: 'string', repeated: true },
    2: { name: 'username', type: 'string' },
    3: { name: 'credential', type: 'string' },
  },
  PeerIdentity: {
    1: { name: 'peerId', type: 'string' },
    2: { name: 'displayName', type: 'string' },
    3: { name: 'identityPubkeyJwk', type: 'string' },
    4: { name: 'ecdhPubkeyJwk', type: 'string' },
    5: { name: 'fingerprintSha256', type: 'string' },
  },
  CreateRoomRequest: {
    1: { name: 'peer', type: 'PeerIdentity' },
    2: { name: 'roomPolicyHash', type: 'string' },
    3: { name: 'ttlSeconds', type: 'int32' },
  },
  CreateRoomResponse: {
    1: { name: 'roomId', type: 'string' },
    2: { name: 'peerId', type: 'string' },
    3: { name: 'sessionToken', type: 'string' },
    4: { name: 'expiresAtUnix', type: 'int64' },
    5: { name: 'iceServers', type: 'IceServer', repeated: true },
  },
  JoinRoomRequest: {
    1: { name: 'roomId', type: 'string' },
    2: { name: 'inviteVerifier', type: 'string' },
    3: { name: 'peer', type: 'PeerIdentity' },
  },
  JoinRoomResponse: {
    1: { name: 'roomId', type: 'string' },
    2: { name: 'peerId', type: 'string' },
    3: { name: 'sessionToken', type: 'string' },
    4: { name: 'expiresAtUnix', type: 'int64' },
    5: { name: 'iceServers', type: 'IceServer', repeated: true },
    6: { name: 'existingPeers', type: 'PeerIdentity', repeated: true },
  },
  SendSignalRequest: {
    1: { name: 'roomId', type: 'string' },
    2: { name: 'targetPeerId', type: 'string' },
    3: { name: 'signalType', type: 'string' },
    4: { name: 'payloadJson', type: 'string' },
    5: { name: 'signatureB64', type: 'string' },
    6: { name: 'seq', type: 'int64' },
    7: { name: 'nonce', type: 'string' },
  },
  SendSignalResponse: {
    1: { name: 'accepted', type: 'bool' },
    2: { name: 'serverTimeUnix', type: 'int64' },
  },
  SubscribeSignalsRequest: {
    1: { name: 'roomId', type: 'string' },
  },
  SignalEvent: {
    1: { name: 'roomId', type: 'string' },
    2: { name: 'fromPeerId', type: 'string' },
    3: { name: 'targetPeerId', type: 'string' },
    4: { name: 'signalType', type: 'string' },
    5: { name: 'payloadJson', type: 'string' },
    6: { name: 'signatureB64', type: 'string' },
    7: { name: 'seq', type: 'int64' },
    8: { name: 'nonce', type: 'string' },
    9: { name: 'serverTimeUnix', type: 'int64' },
    10: { name: 'senderIdentity', type: 'PeerIdentity' },
  },
  RefreshIceCredentialsRequest: {
    1: { name: 'roomId', type: 'string' },
  },
  RefreshIceCredentialsResponse: {
    1: { name: 'iceServers', type: 'IceServer', repeated: true },
    2: { name: 'expiresAtUnix', type: 'int64' },
  },
  CloseRoomRequest: {
    1: { name: 'roomId', type: 'string' },
  },
  CloseRoomResponse: {
    1: { name: 'closed', type: 'bool' },
  },
};

function encodeScalarOrMessage(out, fieldNumber, spec, value) {
  if (value === undefined || value === null) return;
  switch (spec.type) {
    case 'string': {
      const str = String(value);
      if (str.length === 0 && !spec.repeated) return;
      writeBytes(out, fieldNumber, textEncoder.encode(str));
      break;
    }
    case 'int32':
    case 'int64': {
      const num = Number(value);
      if (num === 0 && !spec.repeated) return;
      writeTag(out, fieldNumber, WIRE_VARINT);
      writeVarint(out, Math.trunc(num));
      break;
    }
    case 'bool': {
      const b = Boolean(value);
      if (!b && !spec.repeated) return;
      writeTag(out, fieldNumber, WIRE_VARINT);
      writeVarint(out, b ? 1 : 0);
      break;
    }
    default: {
      const nested = encodeMessage(spec.type, value);
      writeBytes(out, fieldNumber, nested);
      break;
    }
  }
}

export function encodeMessage(schemaName, obj = {}) {
  const schema = SCHEMAS[schemaName];
  if (!schema) {
    throw new Error(`Unknown protobuf schema: ${schemaName}`);
  }
  const out = [];
  const entries = Object.entries(schema);
  for (const [fieldStr, spec] of entries) {
    const fieldNumber = Number(fieldStr);
    const val = obj?.[spec.name];
    if (val === undefined || val === null) continue;
    if (spec.repeated) {
      if (!Array.isArray(val)) continue;
      for (const item of val) {
        encodeScalarOrMessage(out, fieldNumber, spec, item);
      }
    } else {
      encodeScalarOrMessage(out, fieldNumber, spec, val);
    }
  }
  return new Uint8Array(out);
}

function createDefaultObject(schema) {
  const result = {};
  for (const spec of Object.values(schema)) {
    if (spec.repeated) {
      result[spec.name] = [];
    } else if (spec.type === 'string') {
      result[spec.name] = '';
    } else if (spec.type === 'int32' || spec.type === 'int64') {
      result[spec.name] = 0;
    } else if (spec.type === 'bool') {
      result[spec.name] = false;
    } else {
      result[spec.name] = null;
    }
  }
  return result;
}

export function decodeMessage(schemaName, bytes) {
  const schema = SCHEMAS[schemaName];
  if (!schema) {
    throw new Error(`Unknown protobuf schema: ${schemaName}`);
  }
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const result = createDefaultObject(schema);
  const state = { offset: 0 };

  while (state.offset < buf.length) {
    const tag = Number(readVarint(buf, state));
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;
    const spec = schema[fieldNumber];

    if (!spec) {
      skipField(buf, state, wireType);
      continue;
    }

    let decoded;
    if (spec.type === 'string') {
      if (wireType !== WIRE_LENGTH_DELIMITED) {
        throw new Error(`Expected wire type 2 for string field ${spec.name}`);
      }
      const len = Number(readVarint(buf, state));
      const end = state.offset + len;
      if (end > buf.length) throw new Error('Truncated string field');
      decoded = textDecoder.decode(buf.subarray(state.offset, end));
      state.offset = end;
    } else if (spec.type === 'int32' || spec.type === 'int64') {
      if (wireType !== WIRE_VARINT) {
        throw new Error(`Expected wire type 0 for numeric field ${spec.name}`);
      }
      const raw = readVarint(buf, state);
      const signed = spec.type === 'int32' ? BigInt.asIntN(32, raw) : BigInt.asIntN(64, raw);
      decoded = Number(signed);
    } else if (spec.type === 'bool') {
      if (wireType !== WIRE_VARINT) {
        throw new Error(`Expected wire type 0 for bool field ${spec.name}`);
      }
      decoded = readVarint(buf, state) !== 0n;
    } else {
      if (wireType !== WIRE_LENGTH_DELIMITED) {
        throw new Error(`Expected wire type 2 for message field ${spec.name}`);
      }
      const len = Number(readVarint(buf, state));
      const end = state.offset + len;
      if (end > buf.length) throw new Error('Truncated nested message');
      decoded = decodeMessage(spec.type, buf.subarray(state.offset, end));
      state.offset = end;
    }

    if (spec.repeated) {
      result[spec.name].push(decoded);
    } else {
      result[spec.name] = decoded;
    }
  }

  return result;
}

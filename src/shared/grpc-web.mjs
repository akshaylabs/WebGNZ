/**
 * Shared gRPC-Web wire framing & status helpers (application/grpc-web+proto).
 * Frame format: [1 byte flags: 0x00=data, 0x80=trailers][4 bytes uint32BE len][payload]
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const GRPC_WEB_CONTENT_TYPE = 'application/grpc-web+proto';

export const GRPC_STATUS = {
  OK: 0,
  CANCELLED: 1,
  UNKNOWN: 2,
  INVALID_ARGUMENT: 3,
  DEADLINE_EXCEEDED: 4,
  NOT_FOUND: 5,
  ALREADY_EXISTS: 6,
  PERMISSION_DENIED: 7,
  RESOURCE_EXHAUSTED: 8,
  FAILED_PRECONDITION: 9,
  UNIMPLEMENTED: 12,
  INTERNAL: 13,
  UNAVAILABLE: 14,
  UNAUTHENTICATED: 16,
};

export function encodeGrpcFrame(payload, isTrailer = false) {
  const data = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
  const frame = new Uint8Array(5 + data.length);
  frame[0] = isTrailer ? 0x80 : 0x00;
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  view.setUint32(1, data.length, false);
  frame.set(data, 5);
  return frame;
}

export function encodeTrailers(status = GRPC_STATUS.OK, message = '') {
  const safeMsg = encodeURIComponent(String(message || ''));
  const text = `grpc-status:${status}\r\ngrpc-message:${safeMsg}\r\n`;
  return encodeGrpcFrame(textEncoder.encode(text), true);
}

export function decodeTrailers(bytes) {
  const text = textDecoder.decode(bytes);
  const trailers = {};
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    trailers[key] = key === 'grpc-message' ? decodeURIComponent(val) : val;
  }
  return {
    status: Number(trailers['grpc-status'] ?? GRPC_STATUS.UNKNOWN),
    message: trailers['grpc-message'] ?? '',
    raw: trailers,
  };
}

/**
 * Incremental streaming parser for gRPC-Web frames.
 */
export class GrpcFrameParser {
  constructor() {
    this.buffer = new Uint8Array(0);
  }

  push(chunk) {
    const incoming = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    if (incoming.length === 0) return [];

    const combined = new Uint8Array(this.buffer.length + incoming.length);
    combined.set(this.buffer, 0);
    combined.set(incoming, this.buffer.length);
    this.buffer = combined;

    const frames = [];
    while (this.buffer.length >= 5) {
      const view = new DataView(this.buffer.buffer, this.buffer.byteOffset, this.buffer.byteLength);
      const flags = this.buffer[0];
      const length = view.getUint32(1, false);
      if (this.buffer.length < 5 + length) {
        break;
      }
      const data = this.buffer.slice(5, 5 + length);
      this.buffer = this.buffer.slice(5 + length);
      frames.push({
        isTrailer: (flags & 0x80) !== 0,
        data,
      });
    }
    return frames;
  }
}

export class GrpcError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GrpcError';
    this.code = code;
  }
}

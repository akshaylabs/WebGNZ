import {
  GRPC_STATUS,
  GRPC_WEB_CONTENT_TYPE,
  GrpcError,
  GrpcFrameParser,
  decodeTrailers,
  encodeGrpcFrame,
} from './shared/grpc-web.mjs';
import { decodeMessage, encodeMessage } from './shared/proto.mjs';

const SERVICE_PATH = 'webgnz.signaling.v1.SignalingService';

export class GrpcWebSignalingClient {
  constructor(baseUrl = '') {
    this.baseUrl = baseUrl;
  }

  endpoint(method) {
    if (!this.baseUrl) {
      return `${SERVICE_PATH}/${method}`;
    }
    return `${this.baseUrl.replace(/\/+$/, '')}/${SERVICE_PATH}/${method}`;
  }

  async unary(method, reqSchema, resSchema, reqObj, token = '') {
    const payload = encodeMessage(reqSchema, reqObj);
    const frame = encodeGrpcFrame(payload, false);
    const headers = {
      'Content-Type': GRPC_WEB_CONTENT_TYPE,
      'X-Grpc-Web': '1',
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }

    const res = await fetch(this.endpoint(method), {
      method: 'POST',
      headers,
      body: frame,
    });
    if (!res.ok) {
      throw new GrpcError(GRPC_STATUS.UNAVAILABLE, `HTTP ${res.status} from signaling server`);
    }

    const raw = new Uint8Array(await res.arrayBuffer());
    const parser = new GrpcFrameParser();
    const frames = parser.push(raw);

    let message = null;
    let trailers = { status: GRPC_STATUS.OK, message: '' };

    for (const f of frames) {
      if (f.isTrailer) {
        trailers = decodeTrailers(f.data);
      } else {
        message = decodeMessage(resSchema, f.data);
      }
    }

    if (trailers.status !== GRPC_STATUS.OK) {
      throw new GrpcError(trailers.status, trailers.message || `gRPC error ${trailers.status}`);
    }
    if (!message) {
      throw new GrpcError(GRPC_STATUS.INTERNAL, `Empty gRPC response for ${method}`);
    }
    return message;
  }

  createRoom(req) {
    return this.unary('CreateRoom', 'CreateRoomRequest', 'CreateRoomResponse', req);
  }

  joinRoom(req) {
    return this.unary('JoinRoom', 'JoinRoomRequest', 'JoinRoomResponse', req);
  }

  sendSignal(req, token) {
    return this.unary('SendSignal', 'SendSignalRequest', 'SendSignalResponse', req, token);
  }

  refreshIceCredentials(req, token) {
    return this.unary(
      'RefreshIceCredentials',
      'RefreshIceCredentialsRequest',
      'RefreshIceCredentialsResponse',
      req,
      token
    );
  }

  closeRoom(req, token) {
    return this.unary('CloseRoom', 'CloseRoomRequest', 'CloseRoomResponse', req, token);
  }

  async subscribeSignals(roomId, token, { onEvent, onError, onClose, signal }) {
    const frame = encodeGrpcFrame(encodeMessage('SubscribeSignalsRequest', { roomId }), false);
    const res = await fetch(this.endpoint('SubscribeSignals'), {
      method: 'POST',
      headers: {
        'Content-Type': GRPC_WEB_CONTENT_TYPE,
        'X-Grpc-Web': '1',
        Authorization: `Bearer ${token}`,
      },
      body: frame,
      signal,
    });

    if (!res.ok || !res.body) {
      throw new GrpcError(GRPC_STATUS.UNAVAILABLE, `Failed to open gRPC stream (HTTP ${res.status})`);
    }

    const reader = res.body.getReader();
    const parser = new GrpcFrameParser();

    (async () => {
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          const frames = parser.push(value);
          for (const f of frames) {
            if (f.isTrailer) {
              const t = decodeTrailers(f.data);
              if (t.status !== GRPC_STATUS.OK && t.status !== GRPC_STATUS.CANCELLED) {
                onError?.(new GrpcError(t.status, t.message));
              }
              onClose?.(t);
              return;
            }
            const ev = decodeMessage('SignalEvent', f.data);
            await onEvent?.(ev);
          }
        }
        onClose?.({ status: GRPC_STATUS.OK, message: 'EOF' });
      } catch (err) {
        if (err?.name !== 'AbortError') {
          onError?.(err);
        }
      }
    })();
  }
}

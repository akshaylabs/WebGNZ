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
    const preferPoll =
      typeof window !== 'undefined' &&
      Boolean(window.location?.pathname && window.location.pathname !== '/');

    if (preferPoll) {
      await this._subscribePoll(roomId, token, { onEvent, onError, onClose, signal });
      return;
    }

    const frame = encodeGrpcFrame(encodeMessage('SubscribeSignalsRequest', { roomId }), false);
    const headerAbort = new AbortController();
    const abortFromParent = () => headerAbort.abort();
    signal?.addEventListener('abort', abortFromParent, { once: true });

    let headerTimedOut = false;
    const headerTimer = setTimeout(() => {
      headerTimedOut = true;
      headerAbort.abort();
    }, 1500);

    let res;
    try {
      res = await fetch(this.endpoint('SubscribeSignals'), {
        method: 'POST',
        headers: {
          'Content-Type': GRPC_WEB_CONTENT_TYPE,
          'X-Grpc-Web': '1',
          Authorization: `Bearer ${token}`,
        },
        body: frame,
        signal: headerAbort.signal,
      });
    } catch (err) {
      clearTimeout(headerTimer);
      signal?.removeEventListener('abort', abortFromParent);
      if (headerTimedOut && !signal?.aborted) {
        await this._subscribePoll(roomId, token, { onEvent, onError, onClose, signal });
        return;
      }
      throw err;
    }
    clearTimeout(headerTimer);
    signal?.removeEventListener('abort', abortFromParent);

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

  async _subscribePoll(roomId, token, { onEvent, onError, onClose, signal }) {
    const isContinuePoll = (trailer) =>
      trailer.status === GRPC_STATUS.OK &&
      (trailer.message === 'poll_init' ||
        trailer.message === 'poll_batch' ||
        trailer.message === 'poll_timeout');

    const runPoll = async (waitMs) => {
      const frame = encodeGrpcFrame(encodeMessage('SubscribeSignalsRequest', { roomId }), false);
      const res = await fetch(this.endpoint('SubscribeSignals'), {
        method: 'POST',
        headers: {
          'Content-Type': GRPC_WEB_CONTENT_TYPE,
          'X-Grpc-Web': '1',
          'X-Grpc-Web-Mode': 'poll',
          'X-Grpc-Web-Poll-Wait': String(waitMs),
          Authorization: `Bearer ${token}`,
        },
        body: frame,
        signal,
      });

      if (!res.ok) {
        throw new GrpcError(GRPC_STATUS.UNAVAILABLE, `Failed to poll gRPC signals (HTTP ${res.status})`);
      }

      const raw = new Uint8Array(await res.arrayBuffer());
      const frames = new GrpcFrameParser().push(raw);
      let trailer = { status: GRPC_STATUS.OK, message: '' };
      for (const f of frames) {
        if (f.isTrailer) {
          trailer = decodeTrailers(f.data);
        } else {
          const ev = decodeMessage('SignalEvent', f.data);
          await onEvent?.(ev);
        }
      }
      return trailer;
    };

    const initial = await runPoll(0);
    if (!isContinuePoll(initial)) {
      if (initial.status !== GRPC_STATUS.OK && initial.status !== GRPC_STATUS.CANCELLED) {
        throw new GrpcError(initial.status, initial.message);
      }
      onClose?.(initial);
      return;
    }

    (async () => {
      let consecutiveErrors = 0;
      while (!signal?.aborted) {
        try {
          const trailer = await runPoll(10_000);
          consecutiveErrors = 0;
          if (!isContinuePoll(trailer)) {
            if (trailer.status !== GRPC_STATUS.OK && trailer.status !== GRPC_STATUS.CANCELLED) {
              onError?.(new GrpcError(trailer.status, trailer.message));
            }
            onClose?.(trailer);
            return;
          }
        } catch (err) {
          if (err?.name === 'AbortError' || signal?.aborted) {
            return;
          }
          consecutiveErrors += 1;
          if (consecutiveErrors >= 5) {
            onError?.(err);
            onClose?.({ status: GRPC_STATUS.UNAVAILABLE, message: err?.message || 'Poll failed' });
            return;
          }
          await new Promise((r) => setTimeout(r, 500));
        }
      }
    })();
  }
}

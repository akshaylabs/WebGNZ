import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  GRPC_STATUS,
  GRPC_WEB_CONTENT_TYPE,
  GrpcError,
  GrpcFrameParser,
  encodeGrpcFrame,
  encodeTrailers,
} from '../shared/grpc-web.mjs';
import { decodeMessage, encodeMessage } from '../shared/proto.mjs';
import { SignalingService } from './signaling-service.mjs';
import { RateLimiter, TokenAuthority } from './zta.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, '..');
const CLIENT_DIR = path.join(SRC_DIR, 'client');
const SHARED_DIR = path.join(SRC_DIR, 'shared');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.proto': 'text/plain; charset=utf-8',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
};

function parseCsvEnv(val, fallback = []) {
  if (!val) return fallback;
  return val
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

async function readBodyBytes(req, limitBytes = 256 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > limitBytes) {
      throw new GrpcError(GRPC_STATUS.RESOURCE_EXHAUSTED, 'Request payload too large');
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function sendGrpcUnaryError(res, err) {
  const code = err instanceof GrpcError ? err.code : GRPC_STATUS.INTERNAL;
  const message = err?.message || 'Internal signaling error';
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'Content-Type': GRPC_WEB_CONTENT_TYPE,
    'Cache-Control': 'no-store',
  });
  res.end(encodeTrailers(code, message));
}

function sendGrpcUnaryOk(res, schemaName, payloadObj) {
  const bytes = encodeMessage(schemaName, payloadObj);
  const dataFrame = encodeGrpcFrame(bytes, false);
  const trailerFrame = encodeTrailers(GRPC_STATUS.OK, '');
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'Content-Type': GRPC_WEB_CONTENT_TYPE,
    'Cache-Control': 'no-store',
  });
  res.end(Buffer.concat([dataFrame, trailerFrame]));
}

async function serveStatic(res, baseDir, relPath) {
  const normalized = path.posix.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.resolve(baseDir, normalized);
  if (!fullPath.startsWith(baseDir)) {
    res.writeHead(403, SECURITY_HEADERS);
    res.end('Forbidden');
    return;
  }
  try {
    const content = await fs.readFile(fullPath);
    const ext = path.extname(fullPath);
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-store',
    });
    res.end(content);
  } catch {
    res.writeHead(404, SECURITY_HEADERS);
    res.end('Not found');
  }
}

export function createWebGnzServer(options = {}) {
  const service =
    options.service ||
    new SignalingService({
      tokenAuthority: new TokenAuthority(options.tokenSecret || process.env.ZTA_TOKEN_SECRET),
      stunUrls:
        options.stunUrls ||
        parseCsvEnv(process.env.STUN_URLS, [
          'stun:stun.l.google.com:19302',
          'stun:stun1.l.google.com:19302',
        ]),
      turnUrls: options.turnUrls || parseCsvEnv(process.env.TURN_URLS, []),
      turnSecret: options.turnSecret ?? (process.env.TURN_SECRET || ''),
      turnTtlSeconds: Number(options.turnTtlSeconds || process.env.TURN_TTL_SECONDS || 600),
      maxPeersPerRoom: Number(options.maxPeersPerRoom || process.env.ROOM_MAX_PEERS || 2),
    });

  const rateLimiter = new RateLimiter({ maxRequests: 240, windowMs: 60_000 });
  const startedAt = Date.now();

  const unaryRoutes = {
    '/webgnz.signaling.v1.SignalingService/CreateRoom': {
      reqSchema: 'CreateRoomRequest',
      resSchema: 'CreateRoomResponse',
      handler: (msg) => service.createRoom(msg),
    },
    '/webgnz.signaling.v1.SignalingService/JoinRoom': {
      reqSchema: 'JoinRoomRequest',
      resSchema: 'JoinRoomResponse',
      handler: (msg) => service.joinRoom(msg),
    },
    '/webgnz.signaling.v1.SignalingService/SendSignal': {
      reqSchema: 'SendSignalRequest',
      resSchema: 'SendSignalResponse',
      handler: (msg, req) => service.sendSignal(msg, req.headers.authorization),
    },
    '/webgnz.signaling.v1.SignalingService/RefreshIceCredentials': {
      reqSchema: 'RefreshIceCredentialsRequest',
      resSchema: 'RefreshIceCredentialsResponse',
      handler: (msg, req) => service.refreshIceCredentials(msg, req.headers.authorization),
    },
    '/webgnz.signaling.v1.SignalingService/CloseRoom': {
      reqSchema: 'CloseRoomRequest',
      resSchema: 'CloseRoomResponse',
      handler: (msg, req) => service.closeRoom(msg, req.headers.authorization),
    },
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    const clientKey =
      req.headers['x-forwarded-for']?.split(',')[0]?.trim() ||
      req.socket?.remoteAddress ||
      'unknown';

    if (req.method === 'GET' && url.pathname === '/healthz') {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        JSON.stringify({
          status: 'ok',
          service: 'webgnz-signaling',
          activeRooms: service.activeRoomCount,
          uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
        })
      );
      return;
    }

    if (req.method === 'POST' && url.pathname.startsWith('/webgnz.signaling.v1.SignalingService/')) {
      if (!rateLimiter.allow(clientKey)) {
        sendGrpcUnaryError(res, new GrpcError(GRPC_STATUS.RESOURCE_EXHAUSTED, 'Rate limit exceeded'));
        return;
      }

      const contentType = (req.headers['content-type'] || '').toLowerCase();
      if (!contentType.startsWith(GRPC_WEB_CONTENT_TYPE)) {
        sendGrpcUnaryError(
          res,
          new GrpcError(
            GRPC_STATUS.INVALID_ARGUMENT,
            `Unsupported Content-Type; expected ${GRPC_WEB_CONTENT_TYPE}`
          )
        );
        return;
      }

      // Server-streaming RPC
      if (url.pathname === '/webgnz.signaling.v1.SignalingService/SubscribeSignals') {
        try {
          const raw = await readBodyBytes(req);
          const parser = new GrpcFrameParser();
          const frames = parser.push(raw);
          const dataFrame = frames.find((f) => !f.isTrailer);
          if (!dataFrame) {
            throw new GrpcError(GRPC_STATUS.INVALID_ARGUMENT, 'Missing gRPC-Web request frame');
          }
          const msg = decodeMessage('SubscribeSignalsRequest', dataFrame.data);
          const isPoll = String(req.headers['x-grpc-web-mode'] || '').toLowerCase() === 'poll';

          if (isPoll) {
            const rawWait = req.headers['x-grpc-web-poll-wait'];
            const pollWaitMs =
              rawWait !== undefined && Number.isFinite(Number(rawWait))
                ? Math.max(0, Math.min(Number(rawWait), 15_000))
                : 10_000;

            let closed = false;
            let cleanup = () => {};
            const bodyChunks = [];
            let flushTimer = null;
            let idleTimer = null;
            const clearTimers = () => {
              if (flushTimer) {
                clearTimeout(flushTimer);
                flushTimer = null;
              }
              if (idleTimer) {
                clearTimeout(idleTimer);
                idleTimer = null;
              }
            };

            const sink = {
              push(event) {
                if (closed || res.writableEnded) return;
                bodyChunks.push(encodeGrpcFrame(encodeMessage('SignalEvent', event), false));
                if (idleTimer) {
                  clearTimeout(idleTimer);
                  idleTimer = null;
                }
                if (!flushTimer) {
                  flushTimer = setTimeout(() => {
                    sink.close(GRPC_STATUS.OK, 'poll_batch');
                  }, 25);
                  flushTimer.unref?.();
                }
              },
              close(status = GRPC_STATUS.OK, message = '') {
                if (closed) return;
                closed = true;
                clearTimers();
                const expectedCycle =
                  status === GRPC_STATUS.OK &&
                  (message === 'poll_batch' ||
                    message === 'poll_timeout' ||
                    message === 'poll_init');
                cleanup(expectedCycle);
                if (res.writableEnded) return;
                bodyChunks.push(encodeTrailers(status, message));
                const payload = Buffer.concat(bodyChunks);
                res.writeHead(200, {
                  ...SECURITY_HEADERS,
                  'Content-Type': GRPC_WEB_CONTENT_TYPE,
                  'Content-Length': String(payload.length),
                  'Cache-Control': 'no-store',
                });
                res.end(payload);
              },
            };

            cleanup = service.subscribeSignals(msg, req.headers.authorization, sink, { poll: true });

            if (!closed && !flushTimer) {
              if (pollWaitMs === 0) {
                sink.close(GRPC_STATUS.OK, 'poll_init');
              } else {
                idleTimer = setTimeout(() => {
                  sink.close(GRPC_STATUS.OK, 'poll_timeout');
                }, pollWaitMs);
                idleTimer.unref?.();
              }
            }

            req.on('aborted', () => {
              if (!closed) {
                closed = true;
                clearTimers();
                cleanup(false);
              }
            });
            res.on('close', () => {
              if (!closed) {
                closed = true;
                clearTimers();
                cleanup(true);
              }
            });
            return;
          }

          res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': GRPC_WEB_CONTENT_TYPE,
            'Cache-Control': 'no-store',
            'X-Accel-Buffering': 'no',
          });
          res.flushHeaders();

          let closed = false;
          const sink = {
            push(event) {
              if (closed || res.writableEnded) return;
              const frame = encodeGrpcFrame(encodeMessage('SignalEvent', event), false);
              res.write(frame);
            },
            close(status = GRPC_STATUS.OK, message = '') {
              if (closed || res.writableEnded) return;
              closed = true;
              res.end(encodeTrailers(status, message));
            },
          };

          const cleanup = service.subscribeSignals(msg, req.headers.authorization, sink);

          const onClose = () => {
            if (!closed) {
              closed = true;
              cleanup();
            }
          };
          req.on('close', onClose);
          res.on('close', onClose);
        } catch (err) {
          if (!res.headersSent) {
            sendGrpcUnaryError(res, err);
          } else if (!res.writableEnded) {
            res.end(
              encodeTrailers(
                err instanceof GrpcError ? err.code : GRPC_STATUS.INTERNAL,
                err?.message || 'Stream error'
              )
            );
          }
        }
        return;
      }

      // Unary RPCs
      const route = unaryRoutes[url.pathname];
      if (!route) {
        sendGrpcUnaryError(res, new GrpcError(GRPC_STATUS.UNIMPLEMENTED, 'Unknown gRPC method'));
        return;
      }

      try {
        const raw = await readBodyBytes(req);
        const parser = new GrpcFrameParser();
        const frames = parser.push(raw);
        const dataFrame = frames.find((f) => !f.isTrailer);
        if (!dataFrame) {
          throw new GrpcError(GRPC_STATUS.INVALID_ARGUMENT, 'Missing gRPC-Web request frame');
        }
        const reqMsg = decodeMessage(route.reqSchema, dataFrame.data);
        const resMsg = await route.handler(reqMsg, req);
        sendGrpcUnaryOk(res, route.resSchema, resMsg);
      } catch (err) {
        sendGrpcUnaryError(res, err);
      }
      return;
    }

    if (req.method === 'GET') {
      if (url.pathname === '/' || url.pathname === '/index.html') {
        await serveStatic(res, CLIENT_DIR, 'index.html');
        return;
      }
      if (url.pathname.startsWith('/shared/')) {
        await serveStatic(res, SHARED_DIR, url.pathname.slice('/shared/'.length));
        return;
      }
      await serveStatic(res, CLIENT_DIR, url.pathname.slice(1));
      return;
    }

    res.writeHead(405, SECURITY_HEADERS);
    res.end('Method Not Allowed');
  });

  return { server, service };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createWebGnzServer();
  server.listen(port, host, () => {
    console.log(`WebGNZ signaling & app server listening at http://${host}:${port}`);
  });
}

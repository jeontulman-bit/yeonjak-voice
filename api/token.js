'use strict';

/**
 * 연작 전파 (음성 테스트) — LiveKit AccessToken 발급 Vercel Serverless Function
 * - 경로: /api/token
 * - 외부 npm 패키지 0개 (Node 내장 crypto 만으로 HS256 JWT 서명)
 * - 환경변수: LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET (+선택 PRESENTER_PIN, LIVEKIT_ROOM)
 */

const crypto = require('node:crypto');

const DEFAULT_PIN = '0520';
const DEFAULT_ROOM = 'yeonjak-voice';
const TOKEN_TTL_SECONDS = 21600;

function setCors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Max-Age', '600');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
}

function sendJson(res, status, obj) {
  setCors(res);
  res.statusCode = status;
  res.end(JSON.stringify(obj));
}

function base64url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function signJwt(payload, secret) {
  const headerPart = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadPart = base64url(JSON.stringify(payload));
  const signingInput = headerPart + '.' + payloadPart;
  const sig = crypto
    .createHmac('sha256', secret)
    .update(signingInput)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
  return signingInput + '.' + sig;
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ba.length !== bb.length) return false;
  try {
    return crypto.timingSafeEqual(ba, bb);
  } catch (e) {
    return false;
  }
}

function readBody(req) {
  if (req.body && typeof req.body === 'object' && !Array.isArray(req.body)) {
    return Promise.resolve({ ok: true, value: req.body });
  }
  if (typeof req.body === 'string') {
    if (!req.body) return Promise.resolve({ ok: true, value: {} });
    try {
      const parsed = JSON.parse(req.body);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return Promise.resolve({ ok: false });
      return Promise.resolve({ ok: true, value: parsed });
    } catch (e) {
      return Promise.resolve({ ok: false });
    }
  }
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      if (!raw) return resolve({ ok: true, value: {} });
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return resolve({ ok: false });
        resolve({ ok: true, value: parsed });
      } catch (e) {
        resolve({ ok: false });
      }
    });
    req.on('error', () => resolve({ ok: false }));
  });
}

module.exports = async function handler(req, res) {
  const method = String((req && req.method) || 'GET').toUpperCase();
  if (method === 'OPTIONS') {
    setCors(res);
    res.statusCode = 200;
    res.end('');
    return;
  }
  if (method !== 'POST') {
    sendJson(res, 405, { ok: false, error: 'POST 로 요청해 주세요. (예: { "role": "viewer" })' });
    return;
  }

  const parsed = await readBody(req);
  if (!parsed.ok) {
    sendJson(res, 400, { ok: false, error: '요청 본문이 올바른 JSON이 아닙니다.' });
    return;
  }
  const body = parsed.value;
  const role = String(body.role || '').trim().toLowerCase();
  if (role !== 'presenter' && role !== 'viewer') {
    sendJson(res, 400, { ok: false, error: 'role 은 "presenter" 또는 "viewer" 여야 합니다.' });
    return;
  }

  const env = process.env || {};
  const expectedPin = String(env.PRESENTER_PIN || DEFAULT_PIN).trim();
  if (role === 'presenter') {
    const pin = String(body.pin === undefined || body.pin === null ? '' : body.pin).trim();
    if (!safeEqual(pin, expectedPin)) {
      sendJson(res, 403, { ok: false, error: '발표자 PIN이 올바르지 않습니다.' });
      return;
    }
  }

  const url = String(env.LIVEKIT_URL || '').trim();
  const apiKey = String(env.LIVEKIT_API_KEY || '').trim();
  const apiSecret = String(env.LIVEKIT_API_SECRET || '').trim();
  const missing = [];
  if (!url) missing.push('LIVEKIT_URL');
  if (!apiKey) missing.push('LIVEKIT_API_KEY');
  if (!apiSecret) missing.push('LIVEKIT_API_SECRET');
  if (missing.length > 0) {
    sendJson(res, 500, {
      ok: false,
      error: 'LiveKit 환경변수가 비어 있습니다: ' + missing.join(', ') +
        ' — Vercel Settings > Environment Variables 에 넣고 Redeploy 해 주세요.',
      missing
    });
    return;
  }

  const room = String(env.LIVEKIT_ROOM || DEFAULT_ROOM).trim() || DEFAULT_ROOM;
  const wantedName = String(body.name === undefined || body.name === null ? '' : body.name).trim();
  const displayName = (wantedName || (role === 'presenter' ? '발표자' : '시청자')).slice(0, 40);
  const identity = role === 'presenter' ? 'presenter' : 'viewer-' + crypto.randomBytes(4).toString('hex');
  const now = Math.floor(Date.now() / 1000);
  const video = {
    roomJoin: true,
    room,
    canPublish: role === 'presenter',
    canSubscribe: true
  };
  if (role === 'presenter') video.canPublishSources = ['microphone'];

  const token = signJwt({
    iss: apiKey,
    sub: identity,
    nbf: now - 10,
    exp: now + TOKEN_TTL_SECONDS,
    name: displayName,
    video
  }, apiSecret);

  sendJson(res, 200, { ok: true, token, url, room, role, identity });
};

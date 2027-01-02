/**
 * Render 免费反代 Worker —— Gmail 代理通道（服务端）v4
 *
 * 关键约束：Render 前面的 Cloudflare 只放行标准 HTTP 方法（GET/POST 等），
 * CONNECT 和 WebSocket Upgrade 都会被 Cloudflare 拦截返回 400。
 * 因此本服务不再依赖 CONNECT，改用「基于 POST 的隧道协议」承载浏览器的 TLS 数据流：
 *
 *   客户端 POST /__tunnel/<targetHost>  body = 二进制隧道数据
 *   响应           = 二进制隧道数据（来自目标）
 *
 * 每条隧道数据格式（自定义二进制帧）：
 *   [1字节标志][2字节大端长度][负载]
 *   标志 0x01 = 数据帧（负载是目标返回的字节，透传给浏览器）
 *   标志 0x02 = 结束帧（目标连接关闭）
 *
 * 客户端为每条隧道维持一个「长轮询」：发一个 POST 拿一批数据，再发下一个 POST。
 * 为简单可靠，采用「请求-响应式隧道」：每个 POST 携带一段客户端->目标的数据，
 * 服务端把它写给目标，然后等待并返回目标->客户端的一段数据。
 *
 * 零依赖（仅 Node 内置模块）。监听端口由环境变量 PORT 提供（Render 默认 10000）。
 */

const http = require('http');
const net = require('net');
const tls = require('tls');

const PORT = process.env.PORT || 10000;

// 令牌通过自定义头 X-Proxy-Token 传递（Proxy-Authorization 会被 Cloudflare 丢弃）
const AUTH_TOKEN = process.env.PROXY_TOKEN || '';

function checkAuth(req) {
  if (!AUTH_TOKEN) return true;
  const custom = req.headers['x-proxy-token'];
  if (custom) return custom === AUTH_TOKEN;
  const h = req.headers['proxy-authorization'] || '';
  return h === `Bearer ${AUTH_TOKEN}`;
}

// ---- 隧道会话管理 ----
// 每个浏览器 CONNECT 对应一个隧道会话，用 sessionId 标识。
// sessions[sessionId] = { socket, target, buffer: Buffer, closed: bool }
const sessions = new Map();
let sessionCounter = 0;

function makeSession(targetHost, targetPort) {
  const id = ++sessionCounter;
  // 关键修正：隧道必须用「纯 TCP」(net.connect) 透传浏览器的 TLS 数据流。
  // 之前用 tls.connect 会让服务端和 Gmail 自动完成一次 TLS 握手，
  // 导致浏览器的 ClientHello 被当成「握手后的应用数据」写到已握手的连接上，Gmail 回 400。
  // 用 net.connect 后，浏览器的 ClientHello/ServerHello/应用数据原样透传，
  // TLS 握手在「浏览器 <-> Gmail」之间端到端完成，服务端只做字节搬运。
  const isTls = targetPort === 443; // 保留字段但不再用于选择连接类型
  const conn = net.connect({ host: targetHost, port: targetPort });

  const session = {
    id, socket: conn, buffer: Buffer.alloc(0), closed: false, opened: false,
    targetHost, targetPort, lastError: null,
    // 关键：tls.connect/net.connect 是异步建连的。建连完成前调用 socket.write()
    // 的数据会进入 TLS socket 的内部写缓冲，握手完成后可能不被冲刷（导致数据被"吞"）。
    // 因此必须等 secureConnect/connect 事件后再放行写入。
    ready: false,
    pendingWrites: [],
  };
  sessions.set(id, session);

  conn.on('data', (d) => { session.buffer = Buffer.concat([session.buffer, d]); });

  const onReady = () => {
    session.opened = true;
    session.ready = true;
    // 冲刷建连完成前排队的写入
    const q = session.pendingWrites;
    session.pendingWrites = [];
    for (const d of q) { try { conn.write(d); } catch (_) {} }
  };
  // 纯 TCP 连接只有 'connect' 事件（不再有 TLS 的 'secureConnect'）
  conn.on('connect', onReady);

  conn.on('error', (e) => { session.closed = true; session.lastError = e.message || String(e); });
  conn.on('close', () => { session.closed = true; });

  return session;
}

// 写入目标：连接就绪则直接写，否则排队等就绪后冲刷
function writeTarget(session, data) {
  if (session.ready) {
    session.socket.write(data);
  } else {
    session.pendingWrites.push(data);
  }
}

// 从会话缓冲区取最多 maxBytes 字节
function drain(session, maxBytes) {
  if (session.buffer.length === 0) return Buffer.alloc(0);
  const take = session.buffer.subarray(0, maxBytes);
  session.buffer = session.buffer.subarray(take.length);
  return take;
}

// ---- 诊断端点 ----
// 从 Render 内部主动探测目标连通性（TCP 连接 + 可选 TLS 握手）
function probeTarget(targetHost, targetPort, useTls) {
  return new Promise((resolve) => {
    const start = Date.now();
    let done = false;
    const finish = (obj) => { if (!done) { done = true; resolve(obj); } };
    try {
      const conn = useTls
        ? tls.connect({ host: targetHost, port: targetPort, servername: targetHost, timeout: 12000 })
        : net.connect({ host: targetHost, port: targetPort, timeout: 12000 });
      conn.once(useTls ? 'secureConnect' : 'connect', () => {
        finish({ ok: true, ms: Date.now() - start });
        conn.destroy();
      });
      conn.once('timeout', () => { finish({ ok: false, error: 'timeout', ms: Date.now() - start }); conn.destroy(); });
      conn.once('error', (e) => { finish({ ok: false, error: e.message || String(e), ms: Date.now() - start }); conn.destroy(); });
    } catch (e) {
      finish({ ok: false, error: e.message || String(e) });
    }
  });
}

// 隧道 POST 按 sessionId 分队列：0x13 可短时挂起等数据，同一隧道内 POST 按顺序响应，
// 不同隧道之间互不阻塞
const tunnelQueues = new Map();

const server = http.createServer((req, res) => {
  // 诊断端点（无需认证）
  if (req.url === '/__diag' || req.url === '/__auth') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      codeVersion: 'v9-gather',
      authTokenSet: !!process.env.PROXY_TOKEN,
      activeSessions: sessions.size,
      receivedProxyAuth: req.headers['proxy-authorization'] || '(none)',
      receivedProxyToken: req.headers['x-proxy-token'] || '(none)',
      host: req.headers['host'],
      method: req.method,
      url: req.url,
    }, null, 2));
    return;
  }

  // 出网连通性诊断: GET /__probe?host=mail.google.com&port=443&tls=1
  if (req.url.startsWith('/__probe')) {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'mail.google.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    const useTls = u.searchParams.get('tls') !== '0';
    probeTarget(host, port, useTls).then((r) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ host, port, tls: useTls, ...r }, null, 2));
    });
    return;
  }

  // 隧道会话状态诊断: GET /__sessions
  if (req.url.startsWith('/__sessions')) {
    const out = [];
    for (const [id, s] of sessions) {
      out.push({
        id: s.id,
        host: s.targetHost,
        port: s.targetPort,
        opened: s.opened,
        closed: s.closed,
        bufferLen: s.buffer.length,
        error: s.lastError || null,
      });
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(out, null, 2));
    return;
  }

  // 自动握手后再写数据: GET /__autohs_write?host=...&port=...&data=...
  // 先让 tls.connect 自动握手, 握手完成后再 write 数据, 验证组合是否可行
  if (req.url.startsWith('/__autohs_write')) {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'mail.google.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    const data = Buffer.from(u.searchParams.get('data') || 'GET / HTTP/1.1\r\nHost: ' + host + '\r\nConnection: close\r\n\r\n', 'utf8');
    const start = Date.now();
    let done = false;
    const finish = (obj) => { if (!done) { done = true; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); } };
    try {
      const session = makeSession(host, port);
      // 等自动握手完成
      const waitReady = setInterval(() => {
        if (session.ready) {
          clearInterval(waitReady);
          // 握手完成, 现在写数据
          writeTarget(session, data);
          // 等回应
          const waitData = setInterval(() => {
            if (session.buffer.length > 0) {
              clearInterval(waitData);
              const b = session.buffer;
              finish({ ok: true, phase: 'read-after-autohs', ms: Date.now() - start, wroteLen: data.length, rxLen: b.length, rxHexHead: b.subarray(0, 48).toString('hex'), rxAscii: b.subarray(0, 48).toString('latin1').replace(/[^\x20-\x7e]/g, '.') });
              session.socket.destroy(); sessions.delete(session.id);
            }
          }, 100);
          setTimeout(() => { if (!done) { clearInterval(waitData); finish({ ok: false, phase: 'timeout-after-write', ms: Date.now() - start, rxLen: session.buffer.length }); session.socket.destroy(); sessions.delete(session.id); } }, 8000);
        } else if (session.closed) {
          clearInterval(waitReady);
          finish({ ok: false, phase: 'closed-before-ready', error: session.lastError, ms: Date.now() - start });
        }
      }, 50);
      setTimeout(() => { if (!done) { clearInterval(waitReady); finish({ ok: false, phase: 'timeout-waiting-ready', ms: Date.now() - start }); session.socket.destroy(); sessions.delete(session.id); } }, 10000);
    } catch (e) {
      finish({ ok: false, error: e.message || String(e) });
    }
    return;
  }

  // 隧道自动握手测试: GET /__autohs?host=...&port=...
  // 建一个隧道会话但完全不写数据, 纯靠 tls.connect 自动握手, 看能否 opened
  if (req.url.startsWith('/__autohs')) {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'mail.google.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    const session = makeSession(host, port);
    const start = Date.now();
    let done = false;
    const finish = (obj) => { if (!done) { done = true; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); } };
    const check = setInterval(() => {
      if (session.opened) {
        clearInterval(check);
        finish({ ok: true, note: 'auto handshake succeeded (no data written)', ms: Date.now() - start, protocol: session.socket.getProtocol && session.socket.getProtocol(), bufferLen: session.buffer.length });
        session.socket.destroy(); sessions.delete(session.id);
      } else if (session.closed) {
        clearInterval(check);
        finish({ ok: false, note: 'session closed before handshake', ms: Date.now() - start, error: session.lastError });
      }
    }, 100);
    setTimeout(() => {
      if (!done) {
        clearInterval(check);
        finish({ ok: false, note: 'timeout waiting for auto handshake', ms: Date.now() - start, opened: session.opened, closed: session.closed, error: session.lastError, bufferLen: session.buffer.length });
        session.socket.destroy(); sessions.delete(session.id);
      }
    }, 10000);
    return;
  }

  // POST 版 minrepro: body = 要写入目标的二进制数据, query 指定 host/port/tls
  // 彻底排除 URL 编码干扰, 验证 POST body 路径
  if (req.url.startsWith('/__minrepro_post') && req.method === 'POST') {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'mail.google.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    const useTls = u.searchParams.get('tls') !== '0';
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const data = Buffer.concat(chunks);
      const start = Date.now();
      let done = false;
      const finish = (obj) => { if (!done) { done = true; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); } };
      try {
        const conn = useTls
          ? tls.connect({ host, port, servername: host })
          : net.connect({ host, port });
        let rx = Buffer.alloc(0);
        conn.on('data', (d) => {
          rx = Buffer.concat([rx, d]);
          finish({ ok: true, phase: 'read', ms: Date.now() - start, sentLen: data.length, sentHexHead: data.subarray(0, 16).toString('hex'), rxLen: rx.length, rxHexHead: rx.subarray(0, 48).toString('hex'), rxAscii: rx.subarray(0, 48).toString('latin1').replace(/[^\x20-\x7e]/g, '.') });
          conn.destroy();
        });
        conn.on(useTls ? 'secureConnect' : 'connect', () => {
          conn.write(data);
          setTimeout(() => { if (!done) { finish({ ok: false, phase: 'timeout-after-write', ms: Date.now() - start, sentLen: data.length, rxLen: rx.length }); conn.destroy(); } }, 8000);
        });
        conn.on('timeout', () => { finish({ ok: false, phase: 'timeout', ms: Date.now() - start }); conn.destroy(); });
        conn.on('error', (e) => { finish({ ok: false, phase: 'error', error: e.message || String(e), ms: Date.now() - start }); conn.destroy(); });
      } catch (e) {
        finish({ ok: false, error: e.message || String(e) });
      }
    });
    return;
  }

  // 抓取 tls.connect 实际发出的 ClientHello 字节: GET /__grabch?host=...&port=...
  // 关键: 包装底层 TCP socket 的 _write, 在 TLS 加密前抓原始字节
  if (req.url.startsWith('/__grabch')) {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'mail.google.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    try {
      // 先建立一个普通 net 连接, 手动包装, 再用 tls.connect 包裹它
      const tcp = net.connect({ host, port });
      let captured = Buffer.alloc(0);
      const origWrite = tcp._write ? tcp._write.bind(tcp) : null;
      // 包装 socket.write (TLS 握手数据经此发出)
      const sockWrite = tcp.write.bind(tcp);
      tcp.write = function (chunk, ...args) {
        if (captured.length === 0 && Buffer.isBuffer(chunk)) captured = Buffer.concat([captured, chunk]);
        return sockWrite(chunk, ...args);
      };
      const conn = tls.connect({ socket: tcp, servername: host, timeout: 12000 });
      conn.on('secureConnect', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          clientHelloLen: captured.length,
          clientHelloHexHead: captured.subarray(0, 32).toString('hex'),
          clientHelloB64: captured.toString('base64'),
        }, null, 2));
        conn.destroy();
      });
      conn.on('timeout', () => { res.writeHead(500); res.end('timeout'); conn.destroy(); });
      conn.on('error', (e) => { res.writeHead(500); res.end(JSON.stringify({ error: e.message })); conn.destroy(); });
    } catch (e) {
      res.writeHead(500); res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  // 完整 TLS 握手测试: GET /__fulltls?host=...&port=...
  // 用 tls.connect 做完整握手(不手动写数据), 验证 Render->目标 的 TLS 是否正常
  if (req.url.startsWith('/__fulltls')) {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'mail.google.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    const start = Date.now();
    let done = false;
    const finish = (obj) => { if (!done) { done = true; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); } };
    try {
      const conn = tls.connect({ host, port, servername: host, timeout: 12000 });
      conn.on('secureConnect', () => {
        finish({ ok: true, ms: Date.now() - start, authorized: conn.authorized, protocol: conn.getProtocol(), cipher: conn.getCipher() && conn.getCipher().name });
        conn.destroy();
      });
      conn.on('timeout', () => { finish({ ok: false, error: 'timeout', ms: Date.now() - start }); conn.destroy(); });
      conn.on('error', (e) => { finish({ ok: false, error: e.message || String(e), code: e.code, ms: Date.now() - start }); conn.destroy(); });
    } catch (e) {
      finish({ ok: false, error: e.message || String(e) });
    }
    return;
  }

  // 最小复现: 完全模拟 makeSession 的写法(异步建连+secureConnect后写入), 对照 https.get
  // GET /__minrepro?host=...&port=...&tls=1&data=...
  if (req.url.startsWith('/__minrepro')) {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'example.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    const useTls = u.searchParams.get('tls') !== '0';
    const data = Buffer.from(u.searchParams.get('data') || 'GET / HTTP/1.1\r\nHost: ' + host + '\r\nConnection: close\r\n\r\n', 'utf8');
    const start = Date.now();
    let done = false;
    const finish = (obj) => { if (!done) { done = true; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); } };
    try {
      // 完全照 makeSession 的写法: 先建连, 立即挂 data, secureConnect 后写入
      const conn = useTls
        ? tls.connect({ host, port, servername: host })
        : net.connect({ host, port });
      let rx = Buffer.alloc(0);
      let wrote = false;
      conn.on('data', (d) => {
        rx = Buffer.concat([rx, d]);
        finish({ ok: true, phase: 'read', ms: Date.now() - start, rxLen: rx.length, wrote,
          // 回显服务端实际收到的 data(发给目标的), 验证是否完整
          sentDataLen: data.length,
          sentDataHexHead: data.subarray(0, 16).toString('hex'),
          hexHead: rx.subarray(0, 48).toString('hex'), asciiHead: rx.subarray(0, 48).toString('latin1').replace(/[^\x20-\x7e]/g, '.') });
        conn.destroy();
      });
      conn.on(useTls ? 'secureConnect' : 'connect', () => {
        conn.write(data);
        wrote = true;
        // 写后设超时
        setTimeout(() => { if (!done) { finish({ ok: false, phase: 'timeout-after-write', ms: Date.now() - start, wrote, rxLen: rx.length }); conn.destroy(); } }, 8000);
      });
      conn.on('timeout', () => { finish({ ok: false, phase: 'timeout', ms: Date.now() - start, wrote }); conn.destroy(); });
      conn.on('error', (e) => { finish({ ok: false, phase: 'error', error: e.message || String(e), ms: Date.now() - start, wrote }); conn.destroy(); });
    } catch (e) {
      finish({ ok: false, error: e.message || String(e) });
    }
    return;
  }

  // 真实 HTTPS GET 测试: GET /__httpsget?url=https://example.com/
  // 用 Node 的 https.get 发完整请求, 验证 Render 能否取回页面
  if (req.url.startsWith('/__httpsget')) {
    const u = new URL(req.url, 'http://x');
    const target = u.searchParams.get('url') || 'https://example.com/';
    const start = Date.now();
    let done = false;
    const finish = (obj) => { if (!done) { done = true; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); } };
    try {
      const tu = new URL(target);
      const mod = tu.protocol === 'https:' ? require('https') : require('http');
      const r = mod.get(target, { timeout: 12000, headers: { 'User-Agent': 'render-probe/1.0' } }, (resp) => {
        let body = Buffer.alloc(0);
        resp.on('data', (c) => { body = Buffer.concat([body, c]); if (body.length > 200000) { finish({ ok: true, status: resp.statusCode, ms: Date.now() - start, bodyLen: body.length, head: body.subarray(0, 200).toString('utf8') }); r.destroy(); } });
        resp.on('end', () => { finish({ ok: true, status: resp.statusCode, ms: Date.now() - start, bodyLen: body.length, head: body.subarray(0, 200).toString('utf8') }); });
      });
      r.on('timeout', () => { finish({ ok: false, error: 'timeout', ms: Date.now() - start }); r.destroy(); });
      r.on('error', (e) => { finish({ ok: false, error: e.message || String(e), ms: Date.now() - start }); r.destroy(); });
    } catch (e) {
      finish({ ok: false, error: e.message || String(e) });
    }
    return;
  }

  // 握手后只读不写: GET /__readonly?host=...&port=...&tls=1
  // 连接目标, 握手完成后不发数据, 只等目标主动推送(如 TLS session ticket / HTTP2 SETTINGS)
  if (req.url.startsWith('/__readonly')) {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'mail.google.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    const useTls = u.searchParams.get('tls') !== '0';
    const start = Date.now();
    let done = false;
    const finish = (obj) => { if (!done) { done = true; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); } };
    try {
      const conn = useTls
        ? tls.connect({ host, port, servername: host, timeout: 12000 })
        : net.connect({ host, port, timeout: 12000 });
      let rx = Buffer.alloc(0);
      let gotData = false;
      conn.on(useTls ? 'secureConnect' : 'connect', () => {
        // 握手完成, 设一个短超时等目标主动推数据
        setTimeout(() => {
          if (!gotData) finish({ ok: true, note: 'no unsolicited data within 3s', ms: Date.now() - start, rxLen: 0 });
          conn.destroy();
        }, 3000);
      });
      conn.on('data', (d) => {
        gotData = true;
        rx = Buffer.concat([rx, d]);
        finish({ ok: true, note: 'unsolicited data received', ms: Date.now() - start, rxLen: rx.length, hexHead: rx.subarray(0, 32).toString('hex') });
        conn.destroy();
      });
      conn.on('timeout', () => { finish({ ok: false, error: 'timeout', ms: Date.now() - start }); conn.destroy(); });
      conn.on('error', (e) => { finish({ ok: false, error: e.message || String(e), ms: Date.now() - start }); conn.destroy(); });
    } catch (e) {
      finish({ ok: false, error: e.message || String(e) });
    }
    return;
  }

  // 写后读回显诊断: GET /__echotarget?host=...&port=...&tls=1&data=...
  // 连接目标 -> 写入 data -> 等待读回显 -> 返回读到的字节
  if (req.url.startsWith('/__echotarget')) {
    const u = new URL(req.url, 'http://x');
    const host = u.searchParams.get('host') || 'mail.google.com';
    const port = parseInt(u.searchParams.get('port') || '443', 10);
    const useTls = u.searchParams.get('tls') !== '0';
    const data = Buffer.from(u.searchParams.get('data') || 'PING', 'utf8');
    const start = Date.now();
    let done = false;
    const finish = (obj) => { if (!done) { done = true; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); } };
    try {
      const conn = useTls
        ? tls.connect({ host, port, servername: host, timeout: 12000 })
        : net.connect({ host, port, timeout: 12000 });
      let rx = Buffer.alloc(0);
      let wrote = false;
      const onReady = () => {
        conn.write(data);
        wrote = true;
      };
      conn.on(useTls ? 'secureConnect' : 'connect', onReady);
      conn.on('data', (d) => {
        rx = Buffer.concat([rx, d]);
        // 读到第一块数据就返回
        finish({
          ok: true, ms: Date.now() - start, wrote,
          echoedBytes: rx.length,
          echoHexHead: rx.subarray(0, 32).toString('hex'),
          note: 'target responded after write',
        });
        conn.destroy();
      });
      conn.on('timeout', () => { finish({ ok: false, error: 'timeout', ms: Date.now() - start, wrote }); conn.destroy(); });
      conn.on('error', (e) => { finish({ ok: false, error: e.message || String(e), ms: Date.now() - start, wrote }); conn.destroy(); });
    } catch (e) {
      finish({ ok: false, error: e.message || String(e) });
    }
    return;
  }

  // Body 回显诊断: POST /__echo  返回收到的 body 的 hex/长度/flag
  if (req.url === '/__echo' && req.method === 'POST') {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const out = Buffer.from(JSON.stringify({
        receivedBytes: body.length,
        firstByteFlag: body.length ? '0x' + body[0].toString(16) : '(empty)',
        hexHead: body.subarray(0, 32).toString('hex'),
        contentLengthHeader: req.headers['content-length'] || '(none)',
        transferEncoding: req.headers['transfer-encoding'] || '(none)',
      }, null, 2));
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': out.length });
      res.end(out);
    });
    return;
  }

  // 深度窥探单个会话内部状态: GET /__peek?id=N
  if (req.url.startsWith('/__peek')) {
    const u = new URL(req.url, 'http://x');
    const sid = parseInt(u.searchParams.get('id') || '0', 10);
    const s = sessions.get(sid);
    if (!s) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'session not found' }));
      return;
    }
    const sockState = s.socket._handle ? 'has-handle' : 'no-handle';
    let tlsState = null;
    if (s.socket instanceof require('tls').TLSSocket) {
      tlsState = {
        authorized: s.socket.authorized,
        authorizationError: s.socket.authorizationError ? String(s.socket.authorizationError) : null,
        encrypted: s.socket.encrypted,
        connecting: s.socket.connecting,
        // 内部写缓冲长度（字节）
        writeBufferLen: s.socket._writeReq ? 'pending' : 'idle',
      };
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      id: s.id,
      host: s.targetHost,
      port: s.targetPort,
      ready: s.ready,
      opened: s.opened,
      closed: s.closed,
      lastError: s.lastError,
      pendingWrites: s.pendingWrites.length,
      pendingWritesBytes: s.pendingWrites.reduce((a, b) => a + b.length, 0),
      bufferLen: s.buffer.length,
      sockState,
      tlsState,
      socketWritable: s.socket.writable,
      socketDestroyed: s.socket.destroyed,
    }, null, 2));
    return;
  }

  if (!checkAuth(req)) {
    res.writeHead(407, { 'Proxy-Authenticate': 'Bearer' });
    res.end('Proxy authentication required');
    return;
  }

  // 隧道端点: POST /__tunnel  body = 二进制帧
  //   首帧(标志0x10): [2字节sessionId][1字节目标端口][目标域名]  —— 建立隧道
  //   数据帧(标志0x11): [2字节sessionId][负载]  —— 客户端->目标 写入数据
  //   结束帧(标志0x12): [2字节sessionId]  —— 关闭
  // 响应: [1字节状态][2字节sessionId][负载]
  if (req.url === '/__tunnel' && req.method === 'POST') {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const queueKey = body.length >= 3 ? body.readUInt16BE(1) : -1;
      const prev = tunnelQueues.get(queueKey) || Promise.resolve();
      const cur = prev.then(() => new Promise((resolve) => {
        let settled = false;
        const done = () => { if (!settled) { settled = true; resolve(); } };
        // 关键：显式设置 Content-Length 并禁用 chunked，否则 Node 会用 chunked
        // 传输编码破坏二进制帧（帧前会被加上 chunk 长度头）。
        const send = (buf) => {
          try {
            res.writeHead(200, {
              'Content-Type': 'application/octet-stream',
              'Content-Length': buf.length,
            });
            res.end(buf);
          } catch (_) {}
          done();
        };
        if (body.length < 1) {
          res.writeHead(400); res.end('empty tunnel frame'); done(); return;
        }
      const flag = body[0];
      const sessionId = body.readUInt16BE(1);

      if (flag === 0x10) {
        // 建立隧道帧: [0x10][2字节id][2字节端口][域名]
        // 端口必须用2字节(1字节只能表示0-255, 443/9999都会溢出被截断)
        const port = body.readUInt16BE(3);
        const host = body.subarray(5).toString('utf8');
        const session = makeSession(host, port);
        const out = Buffer.alloc(4);
        out[0] = 0x20;
        out.writeUInt16BE(session.id, 1);
        out[3] = 0;
        send(out);
        return;
      }

      if (flag === 0x11) {
        // 数据帧: 客户端->目标
        const session = sessions.get(sessionId);
        if (!session || session.closed) {
          const out = Buffer.alloc(4); out[0] = 0x21; out.writeUInt16BE(sessionId, 1); out[3] = 0;
          send(out); return;
        }
        writeTarget(session, body.subarray(3));
        // 帧长度字段只有 2 字节(最大 65535), drain 上限必须 <= 65535, 否则长度溢出导致数据错位
        // 注意：0x11 的响应通常不带数据（客户端随后会用 0x13 拉取），
        // 这里 drain 会偷走本应属于后续 0x13 轮询的数据，导致字节流错位。
        // 因此 0x11 不再 drain，只写不读。
        send(Buffer.from([0x22, 0x00, 0x00]));
        return;
      }

      if (flag === 0x12) {
        // 结束帧
        const session = sessions.get(sessionId);
        if (session) { session.socket.end(); session.closed = true; sessions.delete(sessionId); }
        const out = Buffer.alloc(4); out[0] = 0x23; out.writeUInt16BE(sessionId, 1); out[3] = 0;
        send(out);
        return;
      }

      // 轮询帧: 客户端发 [0x13][2字节id] 拉取目标->客户端的待读数据
      if (flag === 0x13) {
        const session = sessions.get(sessionId);
        if (!session) {
          const out = Buffer.alloc(4); out[0] = 0x21; out.writeUInt16BE(sessionId, 1); out[3] = 0;
          send(out); return;
        }
        // 帧长度字段只有 2 字节(最大 65535), drain 上限必须 <= 65535
        const data = drain(session, 65535);
        if (data.length || session.closed) {
          const out = Buffer.concat([
            Buffer.from([session.closed ? 0x24 : 0x25, (data.length >> 8) & 0xff, data.length & 0xff]),
            data,
          ]);
          send(out);
          return;
        }
        // 空缓冲时挂起本次 POST，等目标吐出数据后再攒 120ms（或攒够 48KB 立即返回），
        // 让单次 POST 带回接近上限的数据，避免每个 16KB TLS 分片白耗一个 ~0.7s 的跨境 RTT。
        // 同一隧道后续 POST 由 tunnelQueues 排队，响应顺序与客户端 SerialQueue 一致。
        let done = false;
        let gather = null;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(maxTimer);
          if (gather) clearTimeout(gather);
          session.socket.removeListener('data', onData);
          session.socket.removeListener('close', onClose);
          const d = drain(session, 65535);
          send(Buffer.concat([
            Buffer.from([session.closed ? 0x24 : 0x25, (d.length >> 8) & 0xff, d.length & 0xff]),
            d,
          ]));
        };
        const onData = () => {
          if (session.closed || session.buffer.length >= 48000) { finish(); return; }
          if (!gather) gather = setTimeout(finish, 120);
        };
        const onClose = () => finish();
        const maxTimer = setTimeout(finish, 800);
        session.socket.on('data', onData);
        session.socket.on('close', onClose);
        return;
      }

      res.writeHead(400); res.end('unknown tunnel flag: 0x' + flag.toString(16));
      done();
      return;
      })).catch(() => {});
      tunnelQueues.set(queueKey, cur);
      cur.then(() => { if (tunnelQueues.get(queueKey) === cur) tunnelQueues.delete(queueKey); });
    });
    return;
  }

  // 普通 HTTP 代理（绝对 URI 或 X-Proxy-Target）—— 保留作为备用
  handlePlainHttp(req, res);
});

function handlePlainHttp(req, res) {
  let targetHost, targetPort, targetPath, isTls;
  const proxyTarget = req.headers['x-proxy-target'];
  if (proxyTarget) {
    const [h, p] = proxyTarget.split(':');
    targetHost = h;
    const explicitTls = req.headers['x-proxy-tls'] === '1';
    targetPort = p ? parseInt(p, 10) : (explicitTls ? 443 : 80);
    isTls = explicitTls || targetPort === 443;
    targetPath = req.url;
  } else {
    let target;
    try { target = new URL(req.url); } catch (_) { res.writeHead(400); res.end('Bad request URI'); return; }
    targetHost = target.hostname;
    isTls = target.protocol === 'https:';
    targetPort = target.port || (isTls ? 443 : 80);
    targetPath = target.pathname + target.search;
  }

  const options = {
    host: targetHost, port: targetPort, method: req.method, path: targetPath,
    headers: { ...req.headers },
  };
  options.headers['host'] = (targetPort === 443 || targetPort === 80) ? targetHost : `${targetHost}:${targetPort}`;
  delete options.headers['proxy-connection'];
  delete options.headers['x-proxy-target'];
  delete options.headers['x-proxy-token'];
  delete options.headers['x-proxy-tls'];

  // 注意：net.connect/tls.connect 的 options.path 会被解释为 Unix socket 路径，
  // 绝不能把 HTTP 请求路径传进去（否则报 connect EACCES /）。
  const socketOpts = { host: targetHost, port: targetPort };
  if (isTls) socketOpts.servername = targetHost;
  const client = isTls ? tls.connect(socketOpts) : net.connect(socketOpts);
  client.on('error', (err) => {
    if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
    res.end('Upstream error: ' + err.message);
  });
  // 显式写出请求行与头，再把请求体管道过去
  let reqHead = `${req.method} ${targetPath} HTTP/1.1\r\n`;
  for (const [k, v] of Object.entries(options.headers)) reqHead += `${k}: ${v}\r\n`;
  client.write(reqHead + '\r\n');
  req.pipe(client, { end: false });

  let headerBuf = Buffer.alloc(0);
  let headerDone = false;
  let chunked = null; // 目标响应为 chunked 时，需先解码再交给 Render 重新分帧
  function feedBody(data) {
    if (!data.length) return;
    if (!chunked) { res.write(data); return; }
    chunked.buf = Buffer.concat([chunked.buf, data]);
    while (!chunked.done) {
      if (chunked.remain > 0) {
        const take = Math.min(chunked.remain, chunked.buf.length);
        if (take > 0) {
          res.write(chunked.buf.subarray(0, take));
          chunked.buf = chunked.buf.subarray(take);
          chunked.remain -= take;
        }
        if (chunked.remain > 0) return;
        if (chunked.buf.length < 2) return; // 等 chunk 尾部 CRLF
        chunked.buf = chunked.buf.subarray(2);
        continue;
      }
      const nl = chunked.buf.indexOf('\r\n');
      if (nl === -1) return;
      const sizeLine = chunked.buf.subarray(0, nl).toString('latin1').split(';')[0].trim();
      const size = parseInt(sizeLine, 16);
      if (Number.isNaN(size)) { chunked.done = true; res.end(); return; }
      chunked.buf = chunked.buf.subarray(nl + 2);
      if (size === 0) {
        chunked.done = true;
        res.end();
        return;
      }
      chunked.remain = size;
    }
  }
  client.on('data', (chunk) => {
    if (headerDone) { feedBody(chunk); return; }
    headerBuf = Buffer.concat([headerBuf, chunk]);
    const idx = headerBuf.indexOf('\r\n\r\n');
    if (idx === -1) return;
    headerDone = true;
    const raw = headerBuf.slice(0, idx).toString('latin1');
    const [statusLine, ...headerLines] = raw.split('\r\n');
    const status = parseInt(statusLine.split(' ')[1], 10) || 200;
    const headersOut = {};
    let isChunked = false;
    for (const line of headerLines) {
      const i = line.indexOf(':');
      if (i > 0) {
        const k = line.slice(0, i).trim().toLowerCase();
        const v = line.slice(i + 1).trim();
        if (k === 'transfer-encoding' || k === 'connection') {
          if (k === 'transfer-encoding' && /chunked/i.test(v)) isChunked = true;
          continue;
        }
        headersOut[k] = v;
      }
    }
    if (isChunked) chunked = { buf: Buffer.alloc(0), remain: 0, done: false };
    res.writeHead(status, headersOut);
    feedBody(headerBuf.slice(idx + 4));
  });
  client.on('end', () => { if (!chunked || !chunked.done) res.end(); });
  res.on('close', () => client.destroy());
}

server.on('clientError', (err, socket) => {
  socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
});

server.listen(PORT, () => {
  console.log(`[gmail-proxy] v4 隧道反代已启动，监听端口 ${PORT}`);
  console.log(`[gmail-proxy] 认证: ${AUTH_TOKEN ? '已启用' : '未启用'}`);
});

process.on('uncaughtException', (err) => {
  console.error('[gmail-proxy] 未捕获异常:', err.message);
});
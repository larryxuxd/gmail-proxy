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
  const isTls = targetPort === 443;
  const conn = isTls
    ? tls.connect({ host: targetHost, port: targetPort, servername: targetHost })
    : net.connect({ host: targetHost, port: targetPort });

  const session = { id, socket: conn, buffer: Buffer.alloc(0), closed: false, opened: false };
  sessions.set(id, session);

  conn.on('data', (d) => { session.buffer = Buffer.concat([session.buffer, d]); });
  conn.on(isTls ? 'secureConnect' : 'connect', () => { session.opened = true; });
  conn.on('error', () => { session.closed = true; });
  conn.on('close', () => { session.closed = true; });

  return session;
}

// 从会话缓冲区取最多 maxBytes 字节
function drain(session, maxBytes) {
  if (session.buffer.length === 0) return Buffer.alloc(0);
  const take = session.buffer.subarray(0, maxBytes);
  session.buffer = session.buffer.subarray(take.length);
  return take;
}

// ---- 诊断端点 ----
server_diag();
function server_diag() {}

const server = http.createServer((req, res) => {
  // 诊断端点（无需认证）
  if (req.url === '/__diag' || req.url === '/__auth') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      codeVersion: 'v4-tunnel',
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
      if (body.length < 1) {
        res.writeHead(400); res.end('empty tunnel frame'); return;
      }
      const flag = body[0];
      const sessionId = body.readUInt16BE(1);

      if (flag === 0x10) {
        // 建立隧道帧: [0x10][2字节id][1字节端口][域名]
        const port = body[3];
        const host = body.subarray(4).toString('utf8');
        const session = makeSession(host, port);
        // 返回 sessionId
        const out = Buffer.alloc(4);
        out[0] = 0x20; // 状态: 隧道已建立
        out.writeUInt16BE(session.id, 1);
        out[3] = 0;
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(out);
        return;
      }

      if (flag === 0x11) {
        // 数据帧: 客户端->目标
        const session = sessions.get(sessionId);
        if (!session || session.closed) {
          const out = Buffer.alloc(4); out[0] = 0x21; out.writeUInt16BE(sessionId, 1); out[3] = 0;
          res.writeHead(200, { 'Content-Type': 'application/octet-stream' }); res.end(out); return;
        }
        session.socket.write(body.subarray(3));
        // 尽量带回一点目标数据（非阻塞尝试）
        const data = drain(session, 65536);
        const out = Buffer.concat([
          Buffer.from([0x22, (data.length >> 8) & 0xff, data.length & 0xff]),
          data,
        ]);
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(out);
        return;
      }

      if (flag === 0x12) {
        // 结束帧
        const session = sessions.get(sessionId);
        if (session) { session.socket.end(); session.closed = true; sessions.delete(sessionId); }
        const out = Buffer.alloc(4); out[0] = 0x23; out.writeUInt16BE(sessionId, 1); out[3] = 0;
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' }); res.end(out);
        return;
      }

      // 轮询帧: 客户端发 [0x13][2字节id] 拉取目标->客户端的待读数据
      if (flag === 0x13) {
        const session = sessions.get(sessionId);
        if (!session) {
          const out = Buffer.alloc(4); out[0] = 0x21; out.writeUInt16BE(sessionId, 1); out[3] = 0;
          res.writeHead(200, { 'Content-Type': 'application/octet-stream' }); res.end(out); return;
        }
        const data = drain(session, 65536);
        const out = Buffer.concat([
          Buffer.from([session.closed ? 0x24 : 0x25, (data.length >> 8) & 0xff, data.length & 0xff]),
          data,
        ]);
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(out);
        return;
      }

      res.writeHead(400); res.end('unknown tunnel flag: 0x' + flag.toString(16));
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
    targetPort = p ? parseInt(p, 10) : 443;
    isTls = targetPort === 443;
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

  const client = isTls ? tls.connect(options) : net.connect(options);
  client.on('error', (err) => {
    if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
    res.end('Upstream error: ' + err.message);
  });
  req.pipe(client);

  let headerBuf = Buffer.alloc(0);
  let headerDone = false;
  client.on('data', (chunk) => {
    if (headerDone) { res.write(chunk); return; }
    headerBuf = Buffer.concat([headerBuf, chunk]);
    const idx = headerBuf.indexOf('\r\n\r\n');
    if (idx === -1) return;
    headerDone = true;
    const raw = headerBuf.slice(0, idx).toString('latin1');
    const [statusLine, ...headerLines] = raw.split('\r\n');
    const status = parseInt(statusLine.split(' ')[1], 10) || 200;
    const headersOut = {};
    for (const line of headerLines) {
      const i = line.indexOf(':');
      if (i > 0) {
        const k = line.slice(0, i).trim().toLowerCase();
        if (k === 'transfer-encoding' || k === 'connection') continue;
        headersOut[k] = line.slice(i + 1).trim();
      }
    }
    res.writeHead(status, headersOut);
    const rest = headerBuf.slice(idx + 4);
    if (rest.length) res.write(rest);
  });
  client.on('end', () => res.end());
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
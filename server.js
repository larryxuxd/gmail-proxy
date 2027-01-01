/**
 * Render 免费反代 Worker —— Gmail 代理通道（服务端）
 *
 * 部署在 Render（Free Web Service），作为本机代理客户端的上游。
 * 支持两种模式：
 *   1) CONNECT 隧道：浏览器/客户端发 "CONNECT host:443"，本服务与目标建立 TLS 并双向透传。
 *   2) 普通 HTTP 代理：GET/POST 等绝对 URI 请求，转发到目标并回传。
 *
 * 零依赖（仅用 Node 内置模块），Render 无需 build 命令，start 即 `node server.js`。
 * 监听端口由环境变量 PORT 提供（Render 默认注入 10000）。
 */

const http = require('http');
const net = require('net');
const tls = require('tls');
 const { once } = require('events');

const PORT = process.env.PORT || 10000;

// 可选：简单访问令牌。
// 注意：Render/Cloudflare 会丢弃标准的 Proxy-Authorization 头，
// 因此令牌通过自定义头 X-Proxy-Token 传递（自定义头不会被过滤）。
const AUTH_TOKEN = process.env.PROXY_TOKEN || '';

function checkAuth(req) {
  if (!AUTH_TOKEN) return true;
  // 优先用 X-Proxy-Token，兼容旧的 Proxy-Authorization: Bearer <token>
  const custom = req.headers['x-proxy-token'];
  if (custom) return custom === AUTH_TOKEN;
  const h = req.headers['proxy-authorization'] || '';
  return h === `Bearer ${AUTH_TOKEN}`;
}

/** 与目标建立 TLS 连接（用于 CONNECT 隧道） */
function connectTls(host, port) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      { host, port, servername: host },
      () => resolve(socket)
    );
    socket.once('error', reject);
  });
}

/** 双向透传两个流，任一端结束即关闭对端写方向 */
function pipeBoth(a, b) {
  a.pipe(b);
  b.pipe(a);
  const done = () => {
    try { b.end(); } catch (_) {}
  };
  a.on('close', done);
  b.on('close', done);
  a.on('error', () => { try { a.destroy(); } catch (_) {} });
  b.on('error', () => { try { b.destroy(); } catch (_) {} });
}

const server = http.createServer();

// ---- 模式 1：CONNECT 隧道 ----
server.on('connect', async (req, clientSocket, head) => {
  if (!checkAuth(req)) {
    clientSocket.write('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
    clientSocket.end();
    return;
  }
  const [host, portStr] = (req.url || '').split(':');
  const port = parseInt(portStr || '443', 10);
  if (!host || !port) {
    clientSocket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
    clientSocket.end();
    return;
  }

  try {
    const upstream = await connectTls(host, port);
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length) upstream.write(head);
    pipeBoth(clientSocket, upstream);
  } catch (err) {
    clientSocket.write(`HTTP/1.1 502 Bad Gateway\r\n\r\n`);
    clientSocket.end();
  }
});

// ---- 诊断端点：无需认证，用于排查部署/环境变量问题 ----
server.on('request', (req, res) => {
  // /__auth 专门诊断认证：显示服务端收到的 auth 头与期望值的比对
  if (req.url === '/__auth') {
    const expected = `Bearer ${process.env.PROXY_TOKEN || ''}`;
    const received = req.headers['proxy-authorization'] || '(none)';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      codeVersion: 'v3-authdiag',
      expected,
      received,
      match: received === expected,
      receivedCharCodes: [...received].map(c => c.charCodeAt(0)).slice(0, 30),
      allHeaders: Object.keys(req.headers),
    }, null, 2));
    return;
  }
  if (req.url === '/__diag') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      codeVersion: 'v3-authdiag',
      authTokenSet: !!process.env.PROXY_TOKEN,
      authTokenLength: (process.env.PROXY_TOKEN || '').length,
      host: req.headers['host'],
    }, null, 2));
    return;
  }

  if (!checkAuth(req)) {
    res.writeHead(407, { 'Proxy-Authenticate': 'Bearer' });
    res.end('Proxy authentication required');
    return;
  }

  // 解析目标：优先用 X-Proxy-Target 头（本机客户端会把真实目标域名放这里，
  // 因为 Render 前面的 Cloudflare 按 Host 路由，Host 必须是 Render 域名才能通过）。
  // 否则回退到绝对 URI 解析。
  let targetHost, targetPort, targetPath, isTls;
  const proxyTarget = req.headers['x-proxy-target'];
  if (proxyTarget) {
    // X-Proxy-Target 形如 "mail.google.com" 或 "mail.google.com:443"
    const [h, p] = proxyTarget.split(':');
    targetHost = h;
    targetPort = p ? parseInt(p, 10) : 443;
    isTls = targetPort === 443;
    targetPath = req.url; // 本机客户端已发相对路径
  } else {
    let target;
    try {
      target = new URL(req.url);
    } catch (_) {
      res.writeHead(400);
      res.end('Bad request URI');
      return;
    }
    targetHost = target.hostname;
    isTls = target.protocol === 'https:';
    targetPort = target.port || (isTls ? 443 : 80);
    targetPath = target.pathname + target.search;
  }

  const options = {
    host: targetHost,
    port: targetPort,
    method: req.method,
    path: targetPath,
    headers: { ...req.headers },
  };
  // 给目标的 Host 头还原为真实目标域名
  options.headers['host'] = targetPort === 443 || targetPort === 80
    ? targetHost
    : `${targetHost}:${targetPort}`;
  delete options.headers['proxy-connection'];
  delete options.headers['x-proxy-target'];

  const client = isTls
    ? tls.connect(options)
    : net.connect(options);

  client.on('error', (err) => {
    if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
    res.end('Upstream error: ' + err.message);
  });

  // 把客户端请求体写给上游
  req.pipe(client);

  // 上游响应头第一行形如 "HTTP/1.1 200 OK"
  client.once(isTls ? 'secureConnect' : 'connect', () => {
    // 等待上游响应头
  });

  let headerBuf = Buffer.alloc(0);
  let headerDone = false;

  client.on('data', (chunk) => {
    if (headerDone) {
      res.write(chunk);
      return;
    }
    headerBuf = Buffer.concat([headerBuf, chunk]);
    const idx = headerBuf.indexOf('\r\n\r\n');
    if (idx === -1) return;
    headerDone = true;
    const raw = headerBuf.slice(0, idx).toString('latin1');
    const [statusLine, ...headerLines] = raw.split('\r\n');
    const [, statusText] = statusLine.split(' ');
    const headers = {};
    for (const line of headerLines) {
      const i = line.indexOf(':');
      if (i > 0) {
        const k = line.slice(0, i).trim().toLowerCase();
        const v = line.slice(i + 1).trim();
        if (k === 'transfer-encoding' || k === 'connection') continue;
        headers[k] = v;
      }
    }
    res.writeHead(parseInt(statusText, 10) || 200, headers);
    const rest = headerBuf.slice(idx + 4);
    if (rest.length) res.write(rest);
  });

  client.on('end', () => res.end());
  res.on('close', () => client.destroy());
});

server.on('clientError', (err, socket) => {
  socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
});

server.listen(PORT, () => {
  console.log(`[gmail-proxy] 反代服务已启动，监听端口 ${PORT}`);
  console.log(`[gmail-proxy] 认证: ${AUTH_TOKEN ? '已启用 PROXY_TOKEN' : '未启用（公开）'}`);
});

// 保持进程存活（Render 免费层会因无请求而休眠，属正常）
process.on('uncaughtException', (err) => {
  console.error('[gmail-proxy] 未捕获异常:', err.message);
});
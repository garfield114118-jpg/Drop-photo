const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { WebSocketServer } = require('ws');
const PORT = process.env.PORT || 3000;
const USERS_FILE = path.join(__dirname, 'users.json');
const manifest = JSON.stringify({ name: 'DropBeam', short_name: 'DropBeam', start_url: '/', display: 'standalone', background_color: '#07070a', theme_color: '#07070a' });

// ---- accounts (passwords hashed with scrypt; sessions live in memory) ----
let users = {}; try { users = JSON.parse(fs.readFileSync(USERS_FILE)); } catch {}
const saveUsers = () => fs.writeFileSync(USERS_FILE, JSON.stringify(users));
const sessions = new Map(); // token -> username
// ---- cloud storage: files on disk under data/<user>/, index in data/index.json ----
const DATA = path.join(__dirname, 'data'), IDX = path.join(DATA, 'index.json'), QUOTA = 1e9, MAXF = 300e6;
fs.mkdirSync(DATA, { recursive: true });
let idx = {}; try { idx = JSON.parse(fs.readFileSync(IDX)); } catch {}
const saveIdx = () => fs.writeFileSync(IDX, JSON.stringify(idx));
const used = n => (idx[n] || []).reduce((a, f) => a + f.size, 0);
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const sidOf = req => (/(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie || '') || [])[1];
const cookieUser = req => sessions.get(sidOf(req));
const ipOf = req => (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
const fails = new Map();
const limited = ip => { const f = fails.get(ip); return f && f.n >= 8 && Date.now() - f.t < 6e5; };
const fail = ip => { const f = fails.get(ip); fails.set(ip, { n: (f && Date.now() - f.t < 6e5 ? f.n : 0) + 1, t: Date.now() }); };
const json = (res, code, o, h = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...h }); res.end(JSON.stringify(o)); };
const readBody = req => new Promise(r => { let b = ''; req.on('data', d => { b += d; if (b.length > 2000) req.destroy(); }); req.on('end', () => { try { r(JSON.parse(b)); } catch { r({}); } }); });
const cookie = (req, v, age) => `sid=${v}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${age}` + (req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '');

const server = http.createServer(async (req, res) => {
  const u = req.url.split('?')[0];
  if (u === '/manifest.json') { res.writeHead(200, { 'Content-Type': 'application/manifest+json' }); return res.end(manifest); }
  if (u === '/api/me') { const n = cookieUser(req); return n ? json(res, 200, { user: n }) : json(res, 401, {}); }
  if (u === '/api/logout' && req.method === 'POST') { sessions.delete(sidOf(req)); return json(res, 200, {}, { 'Set-Cookie': cookie(req, '', 0) }); }
  if ((u === '/api/login' || u === '/api/register') && req.method === 'POST') {
    const ip = ipOf(req), b = await readBody(req);
    const name = String(b.username || '').trim().toLowerCase(), pw = String(b.password || '');
    if (limited(ip)) return json(res, 429, { error: 'ลองผิดหลายครั้งเกินไป รอสักครู่' });
    if (u === '/api/register') {
      if (!/^[a-z0-9_]{3,16}$/.test(name)) return json(res, 400, { error: 'ชื่อผู้ใช้ใช้ a-z 0-9 _ ยาว 3-16 ตัว' });
      if (pw.length < 6 || pw.length > 100) return json(res, 400, { error: 'รหัสผ่านต้องยาว 6 ตัวขึ้นไป' });
      if (users[name]) return json(res, 409, { error: 'ชื่อนี้มีคนใช้แล้ว' });
      const salt = crypto.randomBytes(16).toString('hex');
      users[name] = { salt, hash: hash(pw, salt) }; saveUsers();
    } else {
      const rec = users[name];
      if (!rec || !crypto.timingSafeEqual(Buffer.from(hash(pw, rec.salt), 'hex'), Buffer.from(rec.hash, 'hex'))) {
        fail(ip); return json(res, 401, { error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
      }
    }
    const token = crypto.randomBytes(24).toString('hex'); sessions.set(token, name);
    return json(res, 200, { user: name }, { 'Set-Cookie': cookie(req, token, 2592000) });
  }
  if (u.startsWith('/api/files')) {
    const user = cookieUser(req);
    if (!user) return json(res, 401, { error: 'ต้องเข้าสู่ระบบ' });
    const id = u.split('/')[3], list = idx[user] = idx[user] || [], q = new URL(req.url, 'http://x').searchParams;
    if (!id && req.method === 'GET') return json(res, 200, { files: list.slice().reverse(), used: used(user), quota: QUOTA });
    if (!id && req.method === 'PUT') {
      const len = +req.headers['content-length'] || 0;
      if (!len || len > MAXF) return json(res, 413, { error: 'ไฟล์ใหญ่เกิน 300 MB' });
      if (used(user) + len > QUOTA) return json(res, 413, { error: 'พื้นที่คลาวด์เต็ม' });
      const fid = crypto.randomBytes(8).toString('hex'), dir = path.join(DATA, user);
      fs.mkdirSync(dir, { recursive: true });
      const file = path.join(dir, fid), out = fs.createWriteStream(file); let n = 0;
      req.on('data', d => { n += d.length; if (n > len) req.destroy(); });
      req.on('aborted', () => { out.destroy(); fs.unlink(file, () => {}); });
      out.on('finish', () => {
        if (n !== len) { fs.unlink(file, () => {}); return json(res, 400, { error: 'อัปโหลดไม่สมบูรณ์' }); }
        const meta = { id: fid, name: (q.get('name') || 'file').slice(0, 120), type: (q.get('type') || '').slice(0, 60), size: n, t: Date.now() };
        list.push(meta); saveIdx(); json(res, 200, meta);
      });
      return req.pipe(out);
    }
    const f = list.find(x => x.id === id);
    if (!f) return json(res, 404, { error: 'ไม่พบไฟล์' });
    const fp = path.join(DATA, user, id);
    if (req.method === 'DELETE') { fs.unlink(fp, () => {}); idx[user] = list.filter(x => x !== f); saveIdx(); return json(res, 200, {}); }
    // Only known-safe media types are shown inline; everything else downloads (prevents scripts running from uploads)
    const inl = q.get('dl') !== '1' && /^(image\/(jpeg|png|gif|webp|avif|heic|heif)|video\/(mp4|quicktime|webm))$/.test(f.type);
    res.writeHead(200, { 'Content-Type': inl ? f.type : 'application/octet-stream', 'Content-Length': f.size,
      'Content-Disposition': `${inl ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(f.name)}`,
      'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, max-age=3600' });
    return fs.createReadStream(fp).pipe(res);
  }
  if (u === '/style.css') { res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' }); return res.end(fs.readFileSync(path.join(__dirname, 'style.css'))); }
  if (u === '/') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(fs.readFileSync(path.join(__dirname, 'index.html'))); }
  res.writeHead(404); res.end('Not found');
});

// ---- signaling ----
const wss = new WebSocketServer({ server });
const rooms = new Map(); // room -> Map(peerId -> ws)
const send = (w, m) => w.readyState === 1 && w.send(JSON.stringify(m));

wss.on('connection', (ws, req) => {
  const user = cookieUser(req);
  if (!user) return ws.close(4001, 'auth');
  const q = new URL(req.url, 'http://x').searchParams;
  const code = (q.get('room') || '').replace(/\D/g, '').slice(0, 4);
  const device = String(q.get('dev') || 'Device').replace(/[^\w]/g, '').slice(0, 10) || 'Device';
  // Code -> room by code. No code -> everyone behind the same public IP (same Wi-Fi) shares a room.
  const room = code ? 'c:' + code : 'ip:' + crypto.createHash('sha1').update(ipOf(req)).digest('hex').slice(0, 12);
  const id = crypto.randomUUID().slice(0, 8);
  if (!rooms.has(room)) rooms.set(room, new Map());
  const peers = rooms.get(room);
  ws.alive = true;
  send(ws, { type: 'hello', id, name: user, device, room: code, peers: [...peers.values()].map(p => ({ id: p.pid, name: p.pname, device: p.pdev })) });
  ws.pid = id; ws.pname = user; ws.pdev = device;
  peers.forEach(p => send(p, { type: 'join', peer: { id, name: user, device } }));
  peers.set(id, ws);

  ws.on('pong', () => (ws.alive = true));
  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw); } catch { return; }
    const t = peers.get(m.to); // only peers in the same room are reachable
    if (t && ['offer', 'answer', 'ice'].includes(m.type)) send(t, { type: m.type, from: id, data: m.data });
  });
  ws.on('close', () => {
    peers.delete(id);
    peers.forEach(p => send(p, { type: 'leave', id }));
    if (!peers.size) rooms.delete(room);
  });
});
setInterval(() => wss.clients.forEach(w => { if (!w.alive) return w.terminate(); w.alive = false; w.ping(); }), 30000);
server.listen(PORT, () => console.log('DropBeam running on port ' + PORT));

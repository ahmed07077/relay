// عدى ومنذر - relay server. No dependencies. Run: node server.js  (uses PORT env var)
const http = require('http'), crypto = require('crypto');
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const rooms = new Map(); // code -> {host, clients: Map(cid -> socket), next}
const MAX_CLIENTS = 7;
// abuse limits (self-review hardening)
const MAX_ROOMS = 200, MAX_SOCKETS = 400, PER_IP_SOCKETS = 12, PER_IP_ROOMS = 3, MAX_TEXT = 65536, MAX_FRAG = 262144;
const IDLE_MS = 30 * 60 * 1000, JOIN_FAILS = 12, JOIN_WINDOW = 60 * 1000, BLOCK_MS = 5 * 60 * 1000;
const ipSockets = new Map(), ipRooms = new Map(), ipFails = new Map(); let totalSockets = 0;
const bump = (m, k, d) => { const v = (m.get(k) || 0) + d; if (v <= 0) m.delete(k); else m.set(k, v); };
process.on('uncaughtException', e => { console.log('err', e && e.message); });
setInterval(() => { const n = Date.now(); for (const [k, v] of ipFails) if (n - v.t > BLOCK_MS + JOIN_WINDOW) ipFails.delete(k); }, 60000).unref();

const server = http.createServer((req, res) => { res.writeHead(200, {'Content-Type': 'text/plain; charset=utf-8'}); res.end('oday relay ok, rooms: ' + rooms.size); });

function frame(op, payload) {
  const b = Buffer.from(payload); const n = b.length; let h;
  if (n < 126) h = Buffer.from([0x80 | op, n]);
  else if (n < 65536) { h = Buffer.alloc(4); h[0] = 0x80 | op; h[1] = 126; h.writeUInt16BE(n, 2); }
  else { h = Buffer.alloc(10); h[0] = 0x80 | op; h[1] = 127; h.writeBigUInt64BE(BigInt(n), 2); }
  return Buffer.concat([h, b]);
}
function send(s, text) { if (s && !s.destroyed) { try { s.write(frame(1, text)); } catch (e) {} } }

server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  const ip = (req.headers['x-forwarded-for'] || '').split(',').pop().trim() || socket.remoteAddress || '?';
  if (!key || typeof key !== 'string' || key.length > 64 || totalSockets >= MAX_SOCKETS || (ipSockets.get(ip) || 0) >= PER_IP_SOCKETS) { socket.destroy(); return; }
  totalSockets++; bump(ipSockets, ip, 1); let counted = true;
  const release = () => { if (counted) { counted = false; totalSockets--; bump(ipSockets, ip, -1); } };
  socket.on('close', release);
  socket.setTimeout(IDLE_MS, () => socket.destroy());
  let wcount = 0, wstart = Date.now();
  const rateOk = lim => { const n = Date.now(); if (n - wstart > 1000) { wstart = n; wcount = 0; } return ++wcount <= lim; };
  const acc = crypto.createHash('sha1').update(key + GUID).digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + acc + '\r\n\r\n');
  socket.setNoDelay(true);
  const st = { role: null, room: null, cid: 0 };
  let buf = Buffer.alloc(0), frag = null;

  function onText(t) {
    const i = t.indexOf('|'); const cmd = i < 0 ? t : t.slice(0, i); const rest = i < 0 ? '' : t.slice(i + 1);
    if (st.role === null) {
      if (cmd === 'H') {
        if (rooms.size >= MAX_ROOMS || (ipRooms.get(ip) || 0) >= PER_IP_ROOMS) { send(socket, 'E|busy'); return; }
        st.ip = ip; bump(ipRooms, ip, 1);
        let code; do { code = String(1000 + Math.floor(Math.random() * 9000)); } while (rooms.has(code));
        const r = { host: socket, clients: new Map(), next: 1 }; rooms.set(code, r); st.role = 'host'; st.room = code; send(socket, 'OK|' + code);
      } else if (cmd === 'J') {
        const f = ipFails.get(ip) || { n: 0, t: Date.now(), until: 0 }; const now = Date.now();
        if (f.until > now) { send(socket, 'E|ratelimit'); return; }
        const r = /^[0-9]{4}$/.test(rest.trim()) ? rooms.get(rest.trim()) : null;
        if (!r) { if (now - f.t > JOIN_WINDOW) { f.n = 0; f.t = now; } f.n++; if (f.n > JOIN_FAILS) f.until = now + BLOCK_MS; ipFails.set(ip, f); send(socket, 'E|notfound'); return; }
        if (r.clients.size >= MAX_CLIENTS) { send(socket, 'E|full'); return; }
        const cid = r.next++; r.clients.set(cid, socket); st.role = 'client'; st.room = rest.trim(); st.cid = cid;
        send(socket, 'C'); send(r.host, 'N|' + cid);
      }
      return;
    }
    if (t.length > MAX_TEXT) return;
    if (!rateOk(st.role === 'host' ? 800 : 120)) return;
    const r = rooms.get(st.room); if (!r) return;
    if (st.role === 'client' && cmd === 'M') send(r.host, 'M|' + st.cid + '|' + rest);
    else if (st.role === 'host' && cmd === 'T') { const j = rest.indexOf('|'); const cid = parseInt(rest.slice(0, j)); send(r.clients.get(cid), 'M|' + rest.slice(j + 1)); }
  }
  function onClose() {
    if (st.done) return; st.done = true; if (st.role === 'host' && st.ip) bump(ipRooms, st.ip, -1);
    const r = rooms.get(st.room); if (!r) return;
    if (st.role === 'host') { for (const c of r.clients.values()) { send(c, 'X'); try { c.end(); } catch (e) {} } rooms.delete(st.room); }
    else if (st.role === 'client') { r.clients.delete(st.cid); send(r.host, 'D|' + st.cid); }
  }
  socket.on('data', d => {
    if (buf.length + d.length > 300000) { socket.destroy(); return; }
    buf = Buffer.concat([buf, d]);
    for (;;) {
      if (buf.length < 2) return;
      const op = buf[0] & 15, fin = (buf[0] & 128) !== 0, masked = (buf[1] & 128) !== 0; let len = buf[1] & 127, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      if (len > 200000) { socket.destroy(); return; }
      const need = off + (masked ? 4 : 0) + len; if (buf.length < need) return;
      let p = Buffer.from(buf.slice(off + (masked ? 4 : 0), need));
      if (masked) { const m = buf.slice(off, off + 4); for (let k = 0; k < p.length; k++) p[k] ^= m[k & 3]; }
      buf = buf.slice(need);
      if (op === 8) { try { socket.end(frame(8, '')); } catch (e) {} onClose(); return; }
      if (op === 9) { try { socket.write(frame(10, p)); } catch (e) {} continue; }
      if (op === 1 || op === 0) {
        if (op === 1) frag = p; else if (frag) frag = Buffer.concat([frag, p]);
        if (frag && frag.length > MAX_FRAG) { socket.destroy(); return; }
        if (fin && frag) { try { onText(frag.toString('utf8')); } catch (e) {} frag = null; }
      }
    }
  });
  socket.on('close', onClose); socket.on('error', () => { onClose(); });
});
server.listen(process.env.PORT || 8080, () => console.log('relay up'));

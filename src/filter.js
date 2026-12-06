// Wireshark-style display filters: tcp.port == 80 && ip.addr == 10.0.0.0/8
import { KNOWN_FIELDS } from './dissect.js';

export class FilterError extends Error {}

const WORD_OPS = { eq: '==', ne: '!=', gt: '>', lt: '<', ge: '>=', le: '<=' };

function tokenize(src) {
  const toks = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1, s = '';
      while (j < src.length && src[j] !== c) {
        if (src[j] === '\\' && j + 1 < src.length) { s += src[j + 1]; j += 2; } else s += src[j++];
      }
      if (j >= src.length) throw new FilterError('Unterminated string, missing closing quote');
      toks.push({ t: 'str', v: s, pos: i });
      i = j + 1;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (['&&', '||', '==', '!=', '>=', '<='].includes(two)) { toks.push({ t: 'op', v: two, pos: i }); i += 2; continue; }
    if (['(', ')', '{', '}', ','].includes(c)) { toks.push({ t: c, v: c, pos: i }); i++; continue; }
    if (['>', '<', '!'].includes(c)) { toks.push({ t: 'op', v: c, pos: i }); i++; continue; }
    const m = /^[A-Za-z0-9_.:\/\-]+/.exec(src.slice(i));
    if (!m) throw new FilterError(`Unexpected character "${c}" at position ${i + 1}`);
    let w = m[0];
    const lw = w.toLowerCase();
    if (lw === 'and') toks.push({ t: 'op', v: '&&', pos: i });
    else if (lw === 'or') toks.push({ t: 'op', v: '||', pos: i });
    else if (lw === 'not') toks.push({ t: 'op', v: '!', pos: i });
    else if (WORD_OPS[lw]) toks.push({ t: 'op', v: WORD_OPS[lw], pos: i });
    else if (lw === 'contains' || lw === 'matches' || lw === 'in') toks.push({ t: 'op', v: lw, pos: i });
    else toks.push({ t: 'word', v: w, pos: i });
    i += w.length;
  }
  return toks;
}

function parse(toks) {
  let p = 0;
  const peek = () => toks[p];
  const next = () => toks[p++];
  const isOp = (t, v) => t && t.t === 'op' && t.v === v;
  function or() {
    let l = and();
    while (isOp(peek(), '||')) { next(); l = { k: 'or', l, r: and() }; }
    return l;
  }
  function and() {
    let l = not();
    while (isOp(peek(), '&&')) { next(); l = { k: 'and', l, r: not() }; }
    return l;
  }
  function not() {
    if (isOp(peek(), '!')) { next(); return { k: 'not', e: not() }; }
    return primary();
  }
  function value() {
    const t = next();
    if (!t || (t.t !== 'word' && t.t !== 'str')) throw new FilterError('Expected a value after the operator');
    return t;
  }
  function primary() {
    const t = next();
    if (!t) throw new FilterError('Unexpected end of filter');
    if (t.t === '(') {
      const e = or();
      if (!peek() || peek().t !== ')') throw new FilterError('Missing closing parenthesis');
      next();
      return e;
    }
    if (t.t !== 'word') throw new FilterError(`Expected a field name, found "${t.v}"`);
    const field = t.v;
    const o = peek();
    if (o && o.t === 'op' && ['==', '!=', '>', '<', '>=', '<=', 'contains', 'matches'].includes(o.v)) {
      next();
      const v = value();
      if (o.v === 'matches') {
        try { new RegExp(v.v); } catch (e) { throw new FilterError('Invalid regular expression: ' + v.v); }
      }
      return { k: 'cmp', field, op: o.v, val: v };
    }
    if (isOp(o, 'in')) {
      next();
      if (!peek() || peek().t !== '{') throw new FilterError('Expected { after "in"');
      next();
      const vals = [];
      while (peek() && peek().t !== '}') {
        if (peek().t === ',') { next(); continue; }
        vals.push(value());
      }
      if (!peek()) throw new FilterError('Missing closing } in set');
      next();
      return { k: 'in', field, vals };
    }
    return { k: 'has', field };
  }
  const ast = or();
  if (p < toks.length) throw new FilterError(`Unexpected "${toks[p].v}" at position ${toks[p].pos + 1}`);
  return ast;
}

function ipToNum(s) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);
  if (!m) return null;
  return ((+m[1] << 24) | (+m[2] << 16) | (+m[3] << 8) | +m[4]) >>> 0;
}
function matchVal(fv, tok, op) {
  const raw = tok.v;
  if (op === 'contains') return String(fv).includes(raw);
  if (op === 'matches') return new RegExp(raw, 'i').test(String(fv));
  if (tok.t === 'word') {
    if (/\/\d+$/.test(raw) && typeof fv === 'string' && ipToNum(fv) !== null) {
      const [ip, bits] = raw.split('/');
      const n = ipToNum(ip);
      if (n !== null) {
        const mask = +bits === 0 ? 0 : (~0 << (32 - +bits)) >>> 0;
        return ((ipToNum(fv) & mask) >>> 0) === ((n & mask) >>> 0);
      }
    }
    if (/^(0x[0-9a-f]+|\d+(\.\d+)?)$/i.test(raw) && typeof fv === 'number') {
      const num = Number(raw);
      return cmp(fv, num, op);
    }
    if (raw === 'true' || raw === 'false') return cmp(fv === true ? 1 : fv === false ? 0 : fv, raw === 'true' ? 1 : 0, op);
    if (typeof fv === 'boolean') return cmp(fv ? 1 : 0, Number(raw), op);
    if (typeof fv === 'string' && /^[0-9a-f:]+$/i.test(raw)) return cmp(fv.toLowerCase(), raw.toLowerCase(), op);
  }
  if (typeof fv === 'number' && !Number.isNaN(Number(raw))) return cmp(fv, Number(raw), op);
  return cmp(String(fv), raw, op);
}
function cmp(a, b, op) {
  switch (op) {
    case '==': return a === b;
    case '!=': return a !== b;
    case '>': return a > b;
    case '<': return a < b;
    case '>=': return a >= b;
    case '<=': return a <= b;
    default: return false;
  }
}

function evaluate(ast, fields) {
  switch (ast.k) {
    case 'or': return evaluate(ast.l, fields) || evaluate(ast.r, fields);
    case 'and': return evaluate(ast.l, fields) && evaluate(ast.r, fields);
    case 'not': return !evaluate(ast.e, fields);
    case 'has': return ast.field in fields;
    case 'in': {
      const fvs = fields[ast.field];
      return !!fvs && fvs.some((fv) => ast.vals.some((t) => matchVal(fv, t, '==')));
    }
    case 'cmp': {
      const fvs = fields[ast.field];
      if (!fvs) return false;
      // != means "no value of this field equals it" (the field must be present).
      if (ast.op === '!=') return fvs.every((fv) => matchVal(fv, ast.val, '!='));
      return fvs.some((fv) => matchVal(fv, ast.val, ast.op));
    }
    default: return false;
  }
}
function fieldsOf(ast, out = new Set()) {
  if (ast.k === 'or' || ast.k === 'and') { fieldsOf(ast.l, out); fieldsOf(ast.r, out); }
  else if (ast.k === 'not') fieldsOf(ast.e, out);
  else out.add(ast.field);
  return out;
}

export function compileFilter(src) {
  src = (src || '').trim();
  if (!src) return { test: () => true, warnings: [] };
  const ast = parse(tokenize(src));
  const warnings = [];
  for (const f of fieldsOf(ast)) if (!KNOWN_FIELDS.has(f)) warnings.push(f);
  return { test: (pkt) => evaluate(ast, pkt.fields), warnings };
}

export const FILTER_EXAMPLES = [
  ['tcp.flags.syn == 1 && tcp.flags.ack == 0', 'TCP connection attempts (SYN without ACK)'],
  ['dns', 'Only DNS packets'],
  ['dns.qry.name contains "example"', 'DNS queries mentioning example'],
  ['ip.addr == 10.0.0.0/8', 'Anything to or from a private 10.x network'],
  ['tcp.port in {80 443}', 'Web traffic by port'],
  ['http.request.method == "GET"', 'HTTP GET requests'],
  ['tls.handshake.type == 1', 'TLS Client Hello messages'],
  ['!(arp || icmp)', 'Everything except ARP and ping'],
  ['frame.len > 200', 'Large frames'],
  ['tcp.checksum.status == "Bad" || ip.checksum.status == "Bad"', 'Packets with bad checksums'],
];

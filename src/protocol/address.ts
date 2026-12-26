import net from 'node:net';
import {
  AddressFamily,
  STUN_MAGIC_COOKIE,
  StunProtocolError,
  TRANSACTION_ID_LENGTH,
} from './constants.js';

export type IpFamily = 'IPv4' | 'IPv6';

export interface TransportAddress {
  address: string;
  port: number;
  family: IpFamily;
}

const MAGIC_COOKIE_BYTES = Buffer.alloc(4);
MAGIC_COOKIE_BYTES.writeUInt32BE(STUN_MAGIC_COOKIE, 0);

/**
 * Strips any IPv6 zone ID (e.g. `%eth0`), unwraps IPv4-mapped IPv6 addresses
 * (`::ffff:192.0.2.1` -> `192.0.2.1`), validates the IP, and returns canonical form.
 */
export function normalizeIp(ip: string): { address: string; family: IpFamily } {
  const zoneIdx = ip.indexOf('%');
  const cleaned = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;

  const version = net.isIP(cleaned);
  if (version === 4) {
    return { address: bufferToIpv4(ipv4ToBuffer(cleaned)), family: 'IPv4' };
  }
  if (version === 6) {
    const buf = ipv6ToBuffer(cleaned);
    // Unwrap IPv4-mapped IPv6 address (::ffff:a.b.c.d)
    let isV4Mapped = true;
    for (let i = 0; i < 10; i++) {
      if (buf[i] !== 0) {
        isV4Mapped = false;
        break;
      }
    }
    if (isV4Mapped && buf[10] === 0xff && buf[11] === 0xff) {
      return { address: bufferToIpv4(buf.subarray(12, 16)), family: 'IPv4' };
    }
    return { address: bufferToIpv6(buf), family: 'IPv6' };
  }

  throw new StunProtocolError(`Invalid IP address: "${ip}"`);
}

export function ipv4ToBuffer(ip: string): Buffer {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    throw new StunProtocolError(`Invalid IPv4 address: "${ip}"`);
  }
  const buf = Buffer.alloc(4);
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    if (!/^\d{1,3}$/.test(part)) {
      throw new StunProtocolError(`Invalid IPv4 octet "${part}" in "${ip}"`);
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      throw new StunProtocolError(`IPv4 octet out of range in "${ip}"`);
    }
    buf[i] = n;
  }
  return buf;
}

export function bufferToIpv4(buf: Buffer): string {
  if (buf.length !== 4) {
    throw new StunProtocolError(`IPv4 buffer must be 4 bytes, got ${buf.length}`);
  }
  return `${buf[0]}.${buf[1]}.${buf[2]}.${buf[3]}`;
}

export function ipv6ToBuffer(ip: string): Buffer {
  const zoneIdx = ip.indexOf('%');
  const cleaned = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;

  if (net.isIPv6(cleaned) === false) {
    throw new StunProtocolError(`Invalid IPv6 address: "${ip}"`);
  }

  let working = cleaned;
  let embeddedV4: Buffer | undefined;

  // Handle embedded IPv4 suffix (e.g., ::ffff:192.0.2.1)
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    embeddedV4 = ipv4ToBuffer(tail);
    const high = embeddedV4.readUInt16BE(0).toString(16);
    const low = embeddedV4.readUInt16BE(2).toString(16);
    working = `${working.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) {
    throw new StunProtocolError(`Invalid IPv6 address: "${ip}"`);
  }

  const left = halves[0] ? halves[0].split(':').filter((p) => p.length > 0) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter((p) => p.length > 0) : [];

  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) {
    throw new StunProtocolError(`Invalid IPv6 address: "${ip}"`);
  }
  if (missing < 0) {
    throw new StunProtocolError(`Invalid IPv6 address: "${ip}"`);
  }

  const groups: string[] = [...left, ...new Array<string>(missing).fill('0'), ...right];
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    const val = parseInt(groups[i], 16);
    if (Number.isNaN(val) || val < 0 || val > 0xffff) {
      throw new StunProtocolError(`Invalid IPv6 group "${groups[i]}" in "${ip}"`);
    }
    buf.writeUInt16BE(val, i * 2);
  }
  return buf;
}

/**
 * Formats a 16-byte buffer as a canonical RFC 5952 IPv6 address string.
 */
export function bufferToIpv6(buf: Buffer): string {
  if (buf.length !== 16) {
    throw new StunProtocolError(`IPv6 buffer must be 16 bytes, got ${buf.length}`);
  }

  const groups: number[] = [];
  for (let i = 0; i < 8; i++) {
    groups.push(buf.readUInt16BE(i * 2));
  }

  // Find longest run of consecutive zero groups with length >= 2 (RFC 5952 §4.2)
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }

  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  return `${left}::${right}`;
}

export function ipToBuffer(ip: string): { buffer: Buffer; family: IpFamily } {
  const norm = normalizeIp(ip);
  return {
    buffer: norm.family === 'IPv4' ? ipv4ToBuffer(norm.address) : ipv6ToBuffer(norm.address),
    family: norm.family,
  };
}

export function familyToCode(family: IpFamily): AddressFamily {
  return family === 'IPv4' ? AddressFamily.IPv4 : AddressFamily.IPv6;
}

export function codeToFamily(code: number): IpFamily {
  if (code === AddressFamily.IPv4) return 'IPv4';
  if (code === AddressFamily.IPv6) return 'IPv6';
  throw new StunProtocolError(`Unknown STUN address family: 0x${code.toString(16)}`);
}

function assertValidPort(port: number): void {
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new StunProtocolError(`Invalid port number: ${port}`);
  }
}

export function encodeAddress(addr: TransportAddress): Buffer {
  assertValidPort(addr.port);
  const { buffer: ipBuf, family } = ipToBuffer(addr.address);
  const buf = Buffer.alloc(4 + ipBuf.length);
  buf[0] = 0x00;
  buf[1] = familyToCode(family);
  buf.writeUInt16BE(addr.port, 2);
  ipBuf.copy(buf, 4);
  return buf;
}

export function decodeAddress(buf: Buffer): TransportAddress {
  if (buf.length < 4) {
    throw new StunProtocolError(`Address attribute too short: ${buf.length} bytes`);
  }
  const family = codeToFamily(buf[1]);
  const expectedLen = family === 'IPv4' ? 8 : 20;
  if (buf.length !== expectedLen) {
    throw new StunProtocolError(
      `Invalid ${family} address attribute length: expected ${expectedLen}, got ${buf.length}`,
    );
  }
  const port = buf.readUInt16BE(2);
  const address =
    family === 'IPv4' ? bufferToIpv4(buf.subarray(4, 8)) : bufferToIpv6(buf.subarray(4, 20));
  return { address, port, family };
}

export function encodeXorAddress(addr: TransportAddress, transactionId: Buffer): Buffer {
  if (transactionId.length !== TRANSACTION_ID_LENGTH) {
    throw new StunProtocolError(
      `Transaction ID must be ${TRANSACTION_ID_LENGTH} bytes, got ${transactionId.length}`,
    );
  }
  assertValidPort(addr.port);
  const { buffer: ipBuf, family } = ipToBuffer(addr.address);
  const buf = Buffer.alloc(4 + ipBuf.length);
  buf[0] = 0x00;
  buf[1] = familyToCode(family);
  buf.writeUInt16BE(addr.port ^ (STUN_MAGIC_COOKIE >>> 16), 2);

  if (family === 'IPv4') {
    for (let i = 0; i < 4; i++) {
      buf[4 + i] = ipBuf[i] ^ MAGIC_COOKIE_BYTES[i];
    }
  } else {
    for (let i = 0; i < 4; i++) {
      buf[4 + i] = ipBuf[i] ^ MAGIC_COOKIE_BYTES[i];
    }
    for (let i = 0; i < 12; i++) {
      buf[8 + i] = ipBuf[4 + i] ^ transactionId[i];
    }
  }
  return buf;
}

export function decodeXorAddress(buf: Buffer, transactionId: Buffer): TransportAddress {
  if (transactionId.length !== TRANSACTION_ID_LENGTH) {
    throw new StunProtocolError(
      `Transaction ID must be ${TRANSACTION_ID_LENGTH} bytes, got ${transactionId.length}`,
    );
  }
  if (buf.length < 4) {
    throw new StunProtocolError(`XOR address attribute too short: ${buf.length} bytes`);
  }
  const family = codeToFamily(buf[1]);
  const expectedLen = family === 'IPv4' ? 8 : 20;
  if (buf.length !== expectedLen) {
    throw new StunProtocolError(
      `Invalid ${family} XOR address length: expected ${expectedLen}, got ${buf.length}`,
    );
  }

  const port = buf.readUInt16BE(2) ^ (STUN_MAGIC_COOKIE >>> 16);
  const ipBuf = Buffer.alloc(family === 'IPv4' ? 4 : 16);

  for (let i = 0; i < 4; i++) {
    ipBuf[i] = buf[4 + i] ^ MAGIC_COOKIE_BYTES[i];
  }
  if (family === 'IPv6') {
    for (let i = 0; i < 12; i++) {
      ipBuf[4 + i] = buf[8 + i] ^ transactionId[i];
    }
  }

  const address = family === 'IPv4' ? bufferToIpv4(ipBuf) : bufferToIpv6(ipBuf);
  return { address, port, family };
}

export function isLoopbackIp(ip: string): boolean {
  const norm = normalizeIp(ip);
  if (norm.family === 'IPv4') {
    return norm.address.startsWith('127.');
  }
  return norm.address === '::1';
}

export function ipMatchesCidr(ip: string, cidr: string): boolean {
  const slashIdx = cidr.indexOf('/');
  if (slashIdx === -1) {
    const a = normalizeIp(ip);
    const b = normalizeIp(cidr);
    return a.family === b.family && a.address === b.address;
  }

  const networkStr = cidr.slice(0, slashIdx);
  const prefixStr = cidr.slice(slashIdx + 1);
  if (!/^\d{1,3}$/.test(prefixStr)) {
    throw new StunProtocolError(`Invalid CIDR prefix length in "${cidr}"`);
  }
  const prefix = Number(prefixStr);

  const target = ipToBuffer(ip);
  const network = ipToBuffer(networkStr);

  if (target.family !== network.family) {
    return false;
  }
  const maxBits = target.family === 'IPv4' ? 32 : 128;
  if (prefix < 0 || prefix > maxBits) {
    throw new StunProtocolError(`CIDR prefix length out of range in "${cidr}"`);
  }

  const fullBytes = Math.floor(prefix / 8);
  const remBits = prefix % 8;

  for (let i = 0; i < fullBytes; i++) {
    if (target.buffer[i] !== network.buffer[i]) {
      return false;
    }
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((target.buffer[fullBytes] & mask) !== (network.buffer[fullBytes] & mask)) {
      return false;
    }
  }
  return true;
}

export function formatTransportAddress(addr: TransportAddress): string {
  return addr.family === 'IPv6' ? `[${addr.address}]:${addr.port}` : `${addr.address}:${addr.port}`;
}

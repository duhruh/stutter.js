import crypto from 'node:crypto';
import {
  DEFAULT_NONCE_LIFETIME,
  FINGERPRINT_XOR,
  NONCE_COOKIE,
  STUN_HEADER_LENGTH,
  SecurityFeature,
  StunProtocolError,
} from './constants.js';
import { prepareOpaqueString } from './stringprep.js';

/**
 * Precomputed IEEE 802.3 CRC-32 lookup table (polynomial 0xEDB88320).
 */
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) {
    c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) >>> 0 : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

/**
 * Computes the IEEE 802.3 CRC-32 checksum of a buffer as an unsigned 32-bit integer.
 */
export function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Computes the RFC 8489 §14.7 FINGERPRINT value for a packet prefix that does NOT
 * yet include the 8-byte FINGERPRINT attribute. Adjusts the STUN header length
 * field on a copy of the 20-byte header to include the FINGERPRINT attribute.
 */
export function computeFingerprint(prefixWithoutFingerprint: Buffer): number {
  if (prefixWithoutFingerprint.length < STUN_HEADER_LENGTH) {
    throw new StunProtocolError('Packet buffer too short to compute FINGERPRINT');
  }
  const headerCopy = Buffer.from(prefixWithoutFingerprint.subarray(0, STUN_HEADER_LENGTH));
  const lengthWithFingerprint = prefixWithoutFingerprint.length - STUN_HEADER_LENGTH + 8;
  headerCopy.writeUInt16BE(lengthWithFingerprint, 2);

  let crc = 0xffffffff;
  for (let i = 0; i < headerCopy.length; i++) {
    crc = CRC32_TABLE[(crc ^ headerCopy[i]) & 0xff] ^ (crc >>> 8);
  }
  for (let i = STUN_HEADER_LENGTH; i < prefixWithoutFingerprint.length; i++) {
    crc = CRC32_TABLE[(crc ^ prefixWithoutFingerprint[i]) & 0xff] ^ (crc >>> 8);
  }
  return (((crc ^ 0xffffffff) >>> 0) ^ FINGERPRINT_XOR) >>> 0;
}

/**
 * Verifies the FINGERPRINT attribute of a received STUN packet.
 * Per RFC 8489 §14.7, FINGERPRINT must be the last attribute in the message.
 */
export function verifyFingerprint(rawPacket: Buffer, fingerprintAttrOffset: number): boolean {
  if (fingerprintAttrOffset < STUN_HEADER_LENGTH || fingerprintAttrOffset !== rawPacket.length - 8) {
    return false;
  }
  const expected = rawPacket.readUInt32BE(fingerprintAttrOffset + 4);
  const actual = (crc32(rawPacket.subarray(0, fingerprintAttrOffset)) ^ FINGERPRINT_XOR) >>> 0;
  return actual === expected;
}

/**
 * Derives a short-term credential HMAC key (RFC 8489 §9.1 / §15.4).
 */
export function deriveShortTermKey(password: string): Buffer {
  return Buffer.from(prepareOpaqueString(password, { allowEmpty: true }), 'utf8');
}

/**
 * Derives a long-term credential MD5 HMAC key (RFC 8489 §9.2 / §15.4):
 * key = MD5(username ":" realm ":" OpaqueString(password))
 */
export function deriveLongTermKeyMd5(username: string, realm: string, password: string): Buffer {
  const u = prepareOpaqueString(username);
  const r = prepareOpaqueString(realm, { allowEmpty: true });
  const p = prepareOpaqueString(password, { allowEmpty: true });
  return crypto.createHash('md5').update(`${u}:${r}:${p}`, 'utf8').digest();
}

/**
 * Derives a long-term credential SHA-256 HMAC key (RFC 8489 §9.2 / §15.4):
 * key = SHA-256(username ":" realm ":" OpaqueString(password))
 */
export function deriveLongTermKeySha256(username: string, realm: string, password: string): Buffer {
  const u = prepareOpaqueString(username);
  const r = prepareOpaqueString(realm, { allowEmpty: true });
  const p = prepareOpaqueString(password, { allowEmpty: true });
  return crypto.createHash('sha256').update(`${u}:${r}:${p}`, 'utf8').digest();
}

/**
 * Computes the RFC 8489 §14.4 USERHASH attribute value:
 * USERHASH = SHA-256(username ":" realm)
 */
export function computeUserhash(username: string, realm: string): Buffer {
  const u = prepareOpaqueString(username);
  const r = prepareOpaqueString(realm, { allowEmpty: true });
  return crypto.createHash('sha256').update(`${u}:${r}`, 'utf8').digest();
}

export type IntegrityAlgorithm = 'sha1' | 'sha256';

/**
 * Computes MESSAGE-INTEGRITY (HMAC-SHA1, 20 bytes) or MESSAGE-INTEGRITY-SHA256
 * (HMAC-SHA256, 32 bytes or truncated to 16..32 bytes multiple of 4).
 */
export function computeMessageIntegrity(
  prefixWithoutIntegrity: Buffer,
  key: Buffer,
  algorithm: IntegrityAlgorithm,
  truncateBytes?: number,
): Buffer {
  if (prefixWithoutIntegrity.length < STUN_HEADER_LENGTH) {
    throw new StunProtocolError('Packet buffer too short to compute MESSAGE-INTEGRITY');
  }
  const digestLen = algorithm === 'sha1' ? 20 : truncateBytes ?? 32;
  if (algorithm === 'sha256' && (digestLen < 16 || digestLen > 32 || digestLen % 4 !== 0)) {
    throw new StunProtocolError(
      `Invalid MESSAGE-INTEGRITY-SHA256 length: ${digestLen} (must be 16..32, multiple of 4)`,
    );
  }

  const headerCopy = Buffer.from(prefixWithoutIntegrity.subarray(0, STUN_HEADER_LENGTH));
  const lengthWithIntegrity = prefixWithoutIntegrity.length - STUN_HEADER_LENGTH + 4 + digestLen;
  headerCopy.writeUInt16BE(lengthWithIntegrity, 2);

  const hmac = crypto.createHmac(algorithm, key);
  hmac.update(headerCopy);
  hmac.update(prefixWithoutIntegrity.subarray(STUN_HEADER_LENGTH));
  const digest = hmac.digest();
  return digestLen < digest.length ? digest.subarray(0, digestLen) : digest;
}

/**
 * Constant-time verification of MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256.
 */
export function verifyMessageIntegrity(
  rawPacket: Buffer,
  attrOffset: number,
  attrValue: Buffer,
  key: Buffer,
  algorithm: IntegrityAlgorithm,
): boolean {
  if (attrOffset < STUN_HEADER_LENGTH || attrOffset + 4 + attrValue.length > rawPacket.length) {
    return false;
  }
  if (algorithm === 'sha1' && attrValue.length !== 20) {
    return false;
  }
  if (
    algorithm === 'sha256' &&
    (attrValue.length < 16 || attrValue.length > 32 || attrValue.length % 4 !== 0)
  ) {
    return false;
  }

  const headerCopy = Buffer.from(rawPacket.subarray(0, STUN_HEADER_LENGTH));
  const lengthWithIntegrity = attrOffset - STUN_HEADER_LENGTH + 4 + attrValue.length;
  headerCopy.writeUInt16BE(lengthWithIntegrity, 2);

  const hmac = crypto.createHmac(algorithm, key);
  hmac.update(headerCopy);
  hmac.update(rawPacket.subarray(STUN_HEADER_LENGTH, attrOffset));
  const computed = hmac.digest().subarray(0, attrValue.length);
  return crypto.timingSafeEqual(computed, attrValue);
}

/**
 * Encodes a list of RFC 8489 §18.1 STUN Security Feature bit indices (0..23, MSB first)
 * into a 4-character standard Base64 string.
 * Example: [PASSWORD_ALGORITHMS (0)] -> 'gAAA'; [0, 1] -> 'wAAA'.
 */
export function encodeSecurityFeatures(features: SecurityFeature[]): string {
  const bytes = Buffer.alloc(3, 0);
  for (const bit of features) {
    if (bit < 0 || bit > 23) {
      throw new StunProtocolError(`Invalid security feature bit index: ${bit}`);
    }
    const byteIndex = Math.floor(bit / 8);
    const bitOffset = 7 - (bit % 8);
    bytes[byteIndex] |= 1 << bitOffset;
  }
  return bytes.toString('base64');
}

/**
 * Decodes a 4-character standard Base64 string into the set of enabled
 * RFC 8489 §18.1 STUN Security Feature bit indices.
 */
export function decodeSecurityFeatures(encoded: string): Set<SecurityFeature> {
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.length !== 3) {
    throw new StunProtocolError('Security features encoding must decode to 3 bytes');
  }
  const features = new Set<SecurityFeature>();
  for (let bit = 0; bit < 24; bit++) {
    const byteIndex = Math.floor(bit / 8);
    const bitOffset = 7 - (bit % 8);
    if ((bytes[byteIndex] & (1 << bitOffset)) !== 0) {
      features.add(bit as SecurityFeature);
    }
  }
  return features;
}

export type NonceValidationResult =
  | { valid: true; hasSecurityFeatures: boolean; features: Set<SecurityFeature> }
  | { valid: false; stale: boolean };

export interface NonceManagerOptions {
  /** Server secret used to HMAC-sign stateless nonces. Defaults to random 32 bytes. */
  secret?: Buffer | string;
  /** Nonce validity duration in seconds (default: 600). */
  lifetimeSeconds?: number;
  /** Security feature bits embedded in the RFC 8489 §9.2.2 nonce cookie. */
  securityFeatures?: SecurityFeature[];
  /** Custom clock function for deterministic testing (returns ms since epoch). */
  now?: () => number;
}

/**
 * Stateless HMAC-SHA256 nonce generator and validator with optional RFC 8489 §9.2.2
 * `obMatJos2` security-feature cookie prefixing.
 */
export class NonceManager {
  private readonly secret: Buffer;
  private readonly lifetimeMs: number;
  private readonly prefix: string;
  private readonly configuredFeatures: SecurityFeature[];
  private readonly now: () => number;

  constructor(options: NonceManagerOptions = {}) {
    if (options.secret !== undefined) {
      this.secret = Buffer.isBuffer(options.secret)
        ? Buffer.from(options.secret)
        : Buffer.from(options.secret, 'utf8');
    } else {
      this.secret = crypto.randomBytes(32);
    }
    this.lifetimeMs = (options.lifetimeSeconds ?? DEFAULT_NONCE_LIFETIME) * 1000;
    this.configuredFeatures = options.securityFeatures ? [...options.securityFeatures] : [];
    this.prefix =
      this.configuredFeatures.length > 0
        ? `${NONCE_COOKIE}${encodeSecurityFeatures(this.configuredFeatures)}`
        : '';
    this.now = options.now ?? (() => Date.now());
  }

  get securityFeatures(): ReadonlyArray<SecurityFeature> {
    return this.configuredFeatures;
  }

  /**
   * Generates a fresh stateless nonce, optionally bound to the client's IP address.
   */
  generate(clientAddress = ''): string {
    const timestampSec = Math.floor(this.now() / 1000);
    const tsHex = timestampSec.toString(16).padStart(8, '0');
    const randHex = crypto.randomBytes(8).toString('hex');
    const payload = `${this.prefix}${tsHex}${randHex}`;
    const mac = this.sign(payload, clientAddress);
    return `${payload}${mac}`;
  }

  /**
   * Validates a client-supplied nonce. Distinguishes tampered/foreign nonces
   * (`valid: false, stale: false`) from properly signed expired nonces
   * (`valid: false, stale: true`), both resulting in RFC 8489 438 Stale Nonce.
   */
  validate(nonce: string, clientAddress = ''): NonceValidationResult {
    // Expected tail: 8 hex ts + 16 hex rand + 24 hex mac (48 chars)
    const tailLen = 8 + 16 + 24;
    const minLen = this.prefix.length + tailLen;
    if (nonce.length !== minLen) {
      return { valid: false, stale: false };
    }
    if (this.prefix.length > 0 && !nonce.startsWith(this.prefix)) {
      return { valid: false, stale: false };
    }

    const payload = nonce.slice(0, nonce.length - 24);
    const providedMac = nonce.slice(nonce.length - 24);
    const expectedMac = this.sign(payload, clientAddress);

    const a = Buffer.from(providedMac, 'utf8');
    const b = Buffer.from(expectedMac, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { valid: false, stale: false };
    }

    const tsHex = payload.slice(this.prefix.length, this.prefix.length + 8);
    if (!/^[0-9a-f]{8}$/.test(tsHex)) {
      return { valid: false, stale: false };
    }
    const issuedMs = parseInt(tsHex, 16) * 1000;
    const ageMs = this.now() - issuedMs;
    if (ageMs < -60_000 || ageMs > this.lifetimeMs) {
      return { valid: false, stale: true };
    }

    const hasSecurityFeatures = nonce.startsWith(NONCE_COOKIE) && this.prefix.length >= NONCE_COOKIE.length + 4;
    const features = hasSecurityFeatures
      ? decodeSecurityFeatures(nonce.slice(NONCE_COOKIE.length, NONCE_COOKIE.length + 4))
      : new Set<SecurityFeature>();

    return { valid: true, hasSecurityFeatures, features };
  }

  private sign(payload: string, clientAddress: string): string {
    return crypto
      .createHmac('sha256', this.secret)
      .update(`${payload}|${clientAddress}`, 'utf8')
      .digest('hex')
      .slice(0, 24);
  }
}

/**
 * Checks whether a raw nonce string begins with the RFC 8489 §9.2.2 cookie
 * and returns its decoded security feature set, or null if no cookie is present.
 */
export function parseNonceSecurityFeatures(nonce: string): Set<SecurityFeature> | null {
  if (nonce.length < NONCE_COOKIE.length + 4 || !nonce.startsWith(NONCE_COOKIE)) {
    return null;
  }
  try {
    return decodeSecurityFeatures(nonce.slice(NONCE_COOKIE.length, NONCE_COOKIE.length + 4));
  } catch {
    return null;
  }
}

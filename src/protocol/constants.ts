export const STUN_MAGIC_COOKIE = 0x2112a442;
export const STUN_HEADER_LENGTH = 20;
export const TRANSACTION_ID_LENGTH = 12;
export const FINGERPRINT_XOR = 0x5354554e;

export const CHANNEL_DATA_HEADER_LENGTH = 4;
export const CHANNEL_NUMBER_MIN = 0x4000;
export const CHANNEL_NUMBER_MAX = 0x4fff;
export const CHANNEL_NUMBER_MAX_RFC5766 = 0x7ffe;

export const NONCE_COOKIE = 'obMatJos2';

export const DEFAULT_STUN_PORT = 3478;
export const DEFAULT_STUNS_PORT = 5349;
export const DEFAULT_ALLOCATION_LIFETIME = 600;
export const DEFAULT_MAX_ALLOCATION_LIFETIME = 3600;
export const DEFAULT_PERMISSION_LIFETIME = 300;
export const DEFAULT_CHANNEL_LIFETIME = 600;
export const DEFAULT_RESERVATION_LIFETIME = 30;
export const DEFAULT_NONCE_LIFETIME = 600;
export const DEFAULT_TRANSACTION_CACHE_TTL_MS = 40_000;
export const DEFAULT_MAX_STUN_MESSAGE_SIZE = 65_535;
export const DEFAULT_SOFTWARE = 'stutter.js/1.0.0';

export enum MessageClass {
  REQUEST = 0b00,
  INDICATION = 0b01,
  SUCCESS_RESPONSE = 0b10,
  ERROR_RESPONSE = 0b11,
}

export enum StunMethod {
  BINDING = 0x001,
  ALLOCATE = 0x003,
  REFRESH = 0x004,
  SEND = 0x006,
  DATA = 0x007,
  CREATE_PERMISSION = 0x008,
  CHANNEL_BIND = 0x009,
}

export enum AttributeType {
  // Comprehension-required range (0x0000 - 0x7FFF)
  MAPPED_ADDRESS = 0x0001,
  USERNAME = 0x0006,
  MESSAGE_INTEGRITY = 0x0008,
  ERROR_CODE = 0x0009,
  UNKNOWN_ATTRIBUTES = 0x000a,
  CHANNEL_NUMBER = 0x000c,
  LIFETIME = 0x000d,
  XOR_PEER_ADDRESS = 0x0012,
  DATA = 0x0013,
  REALM = 0x0014,
  NONCE = 0x0015,
  XOR_RELAYED_ADDRESS = 0x0016,
  REQUESTED_ADDRESS_FAMILY = 0x0017,
  EVEN_PORT = 0x0018,
  REQUESTED_TRANSPORT = 0x0019,
  DONT_FRAGMENT = 0x001a,
  MESSAGE_INTEGRITY_SHA256 = 0x001c,
  PASSWORD_ALGORITHM = 0x001d,
  USERHASH = 0x001e,
  XOR_MAPPED_ADDRESS = 0x0020,
  RESERVATION_TOKEN = 0x0022,
  ADDITIONAL_ADDRESS_FAMILY = 0x8000,
  ADDRESS_ERROR_CODE = 0x8001,
  PASSWORD_ALGORITHMS = 0x8002,
  ALTERNATE_DOMAIN = 0x8003,
  SOFTWARE = 0x8022,
  ALTERNATE_SERVER = 0x8023,
  FINGERPRINT = 0x8028,
}

export enum AddressFamily {
  IPv4 = 0x01,
  IPv6 = 0x02,
}

export enum TransportProtocol {
  UDP = 17,
}

export enum PasswordAlgorithmId {
  MD5 = 0x0001,
  SHA256 = 0x0002,
}

export enum SecurityFeature {
  /** Bit 0 (MSB of 24-bit field): Password algorithms negotiation (RFC 8489 §9.2.2) */
  PASSWORD_ALGORITHMS = 0,
  /** Bit 1: Username anonymity / USERHASH (RFC 8489 §9.2.2) */
  USERNAME_ANONYMITY = 1,
}

export enum StunErrorCode {
  TRY_ALTERNATE = 300,
  BAD_REQUEST = 400,
  UNAUTHORIZED = 401,
  FORBIDDEN = 403,
  UNKNOWN_ATTRIBUTE = 420,
  ALLOCATION_MISMATCH = 437,
  STALE_NONCE = 438,
  ADDRESS_FAMILY_NOT_SUPPORTED = 440,
  WRONG_CREDENTIALS = 441,
  UNSUPPORTED_TRANSPORT_PROTOCOL = 442,
  PEER_ADDRESS_FAMILY_MISMATCH = 443,
  ALLOCATION_QUOTA_REACHED = 486,
  SERVER_ERROR = 500,
  INSUFFICIENT_CAPACITY = 508,
}

export const ERROR_REASON_PHRASES: Record<number, string> = {
  [StunErrorCode.TRY_ALTERNATE]: 'Try Alternate',
  [StunErrorCode.BAD_REQUEST]: 'Bad Request',
  [StunErrorCode.UNAUTHORIZED]: 'Unauthorized',
  [StunErrorCode.FORBIDDEN]: 'Forbidden',
  [StunErrorCode.UNKNOWN_ATTRIBUTE]: 'Unknown Attribute',
  [StunErrorCode.ALLOCATION_MISMATCH]: 'Allocation Mismatch',
  [StunErrorCode.STALE_NONCE]: 'Stale Nonce',
  [StunErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED]: 'Address Family Not Supported',
  [StunErrorCode.WRONG_CREDENTIALS]: 'Wrong Credentials',
  [StunErrorCode.UNSUPPORTED_TRANSPORT_PROTOCOL]: 'Unsupported Transport Protocol',
  [StunErrorCode.PEER_ADDRESS_FAMILY_MISMATCH]: 'Peer Address Family Mismatch',
  [StunErrorCode.ALLOCATION_QUOTA_REACHED]: 'Allocation Quota Reached',
  [StunErrorCode.SERVER_ERROR]: 'Server Error',
  [StunErrorCode.INSUFFICIENT_CAPACITY]: 'Insufficient Capacity',
};

/**
 * Encodes a 12-bit STUN method and 2-bit message class into the 16-bit wire
 * message type using RFC 8489 Section 5 bit interleaving:
 *
 *   0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
 *  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *  | 0  0|M11-M7         |C1|M6-M4   |C0|M3-M0     |
 *  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 */
export function encodeMessageType(method: number, messageClass: MessageClass): number {
  if (method < 0 || method > 0x0fff) {
    throw new StunProtocolError(`Invalid STUN method: 0x${method.toString(16)}`);
  }
  const cls = messageClass & 0x03;
  return (
    (method & 0x000f) |
    ((cls & 0x01) << 4) |
    ((method & 0x0070) << 1) |
    ((cls & 0x02) << 7) |
    ((method & 0x0f80) << 2)
  );
}

/**
 * Decodes a 16-bit wire STUN message type into its 12-bit method and 2-bit class.
 */
export function decodeMessageType(rawType: number): { method: number; messageClass: MessageClass } {
  const method =
    (rawType & 0x000f) |
    ((rawType & 0x00e0) >> 1) |
    ((rawType & 0x3e00) >> 2);
  const messageClass = (((rawType & 0x0010) >> 4) | ((rawType & 0x0100) >> 7)) as MessageClass;
  return { method, messageClass };
}

/**
 * RFC 8489 Section 14: attributes in 0x0000..0x7FFF are comprehension-required.
 */
export function isComprehensionRequired(attrType: number): boolean {
  return attrType >= 0x0000 && attrType <= 0x7fff;
}

export class StunProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StunProtocolError';
  }
}

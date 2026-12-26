import crypto from 'node:crypto';
import {
  AttributeType,
  ERROR_REASON_PHRASES,
  MessageClass,
  STUN_HEADER_LENGTH,
  STUN_MAGIC_COOKIE,
  StunMethod,
  StunProtocolError,
  TRANSACTION_ID_LENGTH,
  decodeMessageType,
  encodeMessageType,
} from './constants.js';
import {
  DecodedAttributeEntry,
  KnownStunAttribute,
  StunAttribute,
  decodeAttributes,
  encodeAttribute,
  encodeTlv,
} from './attributes.js';
import {
  IntegrityAlgorithm,
  computeFingerprint,
  computeMessageIntegrity,
} from './crypto.js';

export interface StunMessage {
  method: StunMethod | number;
  messageClass: MessageClass;
  length: number;
  transactionId: Buffer;
  attributes: StunAttribute[];
  entries: DecodedAttributeEntry[];
  unknownRequiredAttributes: number[];
  messageIntegrityOffset?: number;
  messageIntegrityValue?: Buffer;
  messageIntegritySha256Offset?: number;
  messageIntegritySha256Value?: Buffer;
  fingerprintOffset?: number;
  fingerprintValue?: number;
  raw: Buffer;
}

export interface IntegritySpec {
  key: Buffer;
  algorithm: IntegrityAlgorithm;
  truncateBytes?: number;
}

export interface EncodeStunMessageOptions {
  method: StunMethod | number;
  messageClass: MessageClass;
  transactionId?: Buffer;
  attributes?: StunAttribute[];
  /**
   * One or more integrity attributes to append after regular attributes.
   * When both sha1 and sha256 are supplied, MESSAGE-INTEGRITY is placed
   * before MESSAGE-INTEGRITY-SHA256 per RFC 8489 §14.6.
   */
  integrity?: IntegritySpec | IntegritySpec[];
  /** Append FINGERPRINT (CRC-32 XOR 0x5354554E) as the final attribute. */
  fingerprint?: boolean;
}

/**
 * Generates a cryptographically random 96-bit (12-byte) STUN transaction ID.
 */
export function createTransactionId(): Buffer {
  return crypto.randomBytes(TRANSACTION_ID_LENGTH);
}

/**
 * Checks whether a buffer begins with a valid RFC 8489/5389 STUN message header:
 * - At least 20 bytes
 * - Most significant 2 bits of first byte are 00
 * - Magic cookie at bytes 4..7 equals 0x2112A442
 * - Message length at bytes 2..3 is a multiple of 4
 */
export function isStunMessage(buf: Buffer): boolean {
  if (buf.length < STUN_HEADER_LENGTH) {
    return false;
  }
  if ((buf[0] & 0xc0) !== 0) {
    return false;
  }
  if (buf.readUInt32BE(4) !== STUN_MAGIC_COOKIE) {
    return false;
  }
  const msgLen = buf.readUInt16BE(2);
  if ((msgLen & 0x03) !== 0) {
    return false;
  }
  return true;
}

/**
 * Decodes a complete STUN/TURN message buffer.
 */
export function decodeStunMessage(buf: Buffer): StunMessage {
  if (buf.length < STUN_HEADER_LENGTH) {
    throw new StunProtocolError(
      `STUN message too short: expected at least ${STUN_HEADER_LENGTH} bytes, got ${buf.length}`,
    );
  }
  if ((buf[0] & 0xc0) !== 0) {
    throw new StunProtocolError(
      `Invalid STUN leading bits: 0x${buf[0].toString(16)} (top 2 bits must be 00)`,
    );
  }
  const rawType = buf.readUInt16BE(0);
  const length = buf.readUInt16BE(2);
  if ((length & 0x03) !== 0) {
    throw new StunProtocolError(`STUN message length ${length} is not a multiple of 4`);
  }
  const magicCookie = buf.readUInt32BE(4);
  if (magicCookie !== STUN_MAGIC_COOKIE) {
    throw new StunProtocolError(
      `Invalid STUN magic cookie: 0x${magicCookie.toString(16).padStart(8, '0')}`,
    );
  }
  if (buf.length < STUN_HEADER_LENGTH + length) {
    throw new StunProtocolError(
      `Incomplete STUN message: header declares ${length} body bytes, got ${buf.length - STUN_HEADER_LENGTH}`,
    );
  }

  const { method, messageClass } = decodeMessageType(rawType);
  const transactionId = Buffer.from(buf.subarray(8, STUN_HEADER_LENGTH));
  const raw = buf.subarray(0, STUN_HEADER_LENGTH + length);
  const decoded = decodeAttributes(raw, length, transactionId);

  return {
    method,
    messageClass,
    length,
    transactionId,
    attributes: decoded.attributes,
    entries: decoded.entries,
    unknownRequiredAttributes: decoded.unknownRequiredAttributes,
    messageIntegrityOffset: decoded.messageIntegrityOffset,
    messageIntegrityValue: decoded.messageIntegrityValue,
    messageIntegritySha256Offset: decoded.messageIntegritySha256Offset,
    messageIntegritySha256Value: decoded.messageIntegritySha256Value,
    fingerprintOffset: decoded.fingerprintOffset,
    fingerprintValue: decoded.fingerprintValue,
    raw,
  };
}

/**
 * Encodes a STUN/TURN message, automatically calculating MESSAGE-INTEGRITY,
 * MESSAGE-INTEGRITY-SHA256, FINGERPRINT, and the STUN header length field
 * in strict RFC 8489 order.
 */
export function encodeStunMessage(options: EncodeStunMessageOptions): Buffer {
  const transactionId = options.transactionId ?? createTransactionId();
  if (transactionId.length !== TRANSACTION_ID_LENGTH) {
    throw new StunProtocolError(
      `Transaction ID must be ${TRANSACTION_ID_LENGTH} bytes, got ${transactionId.length}`,
    );
  }

  const header = Buffer.alloc(STUN_HEADER_LENGTH);
  header.writeUInt16BE(encodeMessageType(options.method, options.messageClass), 0);
  header.writeUInt16BE(0, 2);
  header.writeUInt32BE(STUN_MAGIC_COOKIE, 4);
  transactionId.copy(header, 8);

  const chunks: Buffer[] = [header];

  // Filter out integrity/fingerprint attributes if caller passed integrity/fingerprint options
  // so they aren't accidentally duplicated in the wrong order.
  const hasIntegrityOpt = options.integrity !== undefined;
  const hasFingerprintOpt = Boolean(options.fingerprint);

  if (options.attributes) {
    for (const attr of options.attributes) {
      if (
        hasIntegrityOpt &&
        (attr.type === AttributeType.MESSAGE_INTEGRITY ||
          attr.type === AttributeType.MESSAGE_INTEGRITY_SHA256)
      ) {
        continue;
      }
      if (hasFingerprintOpt && attr.type === AttributeType.FINGERPRINT) {
        continue;
      }
      chunks.push(encodeAttribute(attr, transactionId));
    }
  }

  let packet = Buffer.concat(chunks);
  packet.writeUInt16BE(packet.length - STUN_HEADER_LENGTH, 2);

  if (options.integrity !== undefined) {
    const specs = Array.isArray(options.integrity) ? [...options.integrity] : [options.integrity];
    // RFC 8489 §14.6: MESSAGE-INTEGRITY (sha1) must precede MESSAGE-INTEGRITY-SHA256 (sha256)
    specs.sort((a, b) => (a.algorithm === b.algorithm ? 0 : a.algorithm === 'sha1' ? -1 : 1));
    for (const spec of specs) {
      const digest = computeMessageIntegrity(packet, spec.key, spec.algorithm, spec.truncateBytes);
      const attrType =
        spec.algorithm === 'sha1'
          ? AttributeType.MESSAGE_INTEGRITY
          : AttributeType.MESSAGE_INTEGRITY_SHA256;
      const tlv = encodeTlv(attrType, digest);
      packet = Buffer.concat([packet, tlv]);
      packet.writeUInt16BE(packet.length - STUN_HEADER_LENGTH, 2);
    }
  }

  if (options.fingerprint) {
    const fpValue = computeFingerprint(packet);
    const fpBuf = Buffer.alloc(4);
    fpBuf.writeUInt32BE(fpValue, 0);
    const tlv = encodeTlv(AttributeType.FINGERPRINT, fpBuf);
    packet = Buffer.concat([packet, tlv]);
    packet.writeUInt16BE(packet.length - STUN_HEADER_LENGTH, 2);
  }

  return packet;
}

/**
 * Finds the first attribute matching the given attribute type.
 */
export function getAttribute<T extends AttributeType>(
  msg: StunMessage,
  type: T,
): Extract<KnownStunAttribute, { type: T }> | undefined {
  for (const attr of msg.attributes) {
    if (attr.type === type && !('rawValue' in attr)) {
      return attr as Extract<KnownStunAttribute, { type: T }>;
    }
  }
  return undefined;
}

/**
 * Finds all attributes matching the given attribute type.
 */
export function getAttributes<T extends AttributeType>(
  msg: StunMessage,
  type: T,
): Array<Extract<KnownStunAttribute, { type: T }>> {
  const result: Array<Extract<KnownStunAttribute, { type: T }>> = [];
  for (const attr of msg.attributes) {
    if (attr.type === type && !('rawValue' in attr)) {
      result.push(attr as Extract<KnownStunAttribute, { type: T }>);
    }
  }
  return result;
}

/**
 * Builds an encoded STUN/TURN Success Response sharing the request's method and transaction ID.
 */
export function buildSuccessResponse(
  request: StunMessage,
  attributes: StunAttribute[],
  options: { integrity?: IntegritySpec | IntegritySpec[]; fingerprint?: boolean } = {},
): Buffer {
  return encodeStunMessage({
    method: request.method,
    messageClass: MessageClass.SUCCESS_RESPONSE,
    transactionId: request.transactionId,
    attributes,
    integrity: options.integrity,
    fingerprint: options.fingerprint,
  });
}

/**
 * Builds an encoded STUN/TURN Error Response sharing the request's method and transaction ID.
 */
export function buildErrorResponse(
  request: StunMessage,
  code: number,
  options: {
    reason?: string;
    extraAttributes?: StunAttribute[];
    integrity?: IntegritySpec | IntegritySpec[];
    fingerprint?: boolean;
  } = {},
): Buffer {
  const reason = options.reason ?? ERROR_REASON_PHRASES[code] ?? 'Error';
  const attributes: StunAttribute[] = [
    { type: AttributeType.ERROR_CODE, value: { code, reason } },
    ...(options.extraAttributes ?? []),
  ];
  return encodeStunMessage({
    method: request.method,
    messageClass: MessageClass.ERROR_RESPONSE,
    transactionId: request.transactionId,
    attributes,
    integrity: options.integrity,
    fingerprint: options.fingerprint,
  });
}

import {
  AddressFamily,
  AttributeType,
  STUN_HEADER_LENGTH,
  StunProtocolError,
  isComprehensionRequired,
} from './constants.js';
import {
  TransportAddress,
  decodeAddress,
  decodeXorAddress,
  encodeAddress,
  encodeXorAddress,
} from './address.js';

export interface PasswordAlgorithmEntry {
  algorithm: number;
  parameters: Buffer;
}

export type UnknownStunAttribute = { type: number; rawValue: Buffer };

export type KnownStunAttribute =
  | { type: AttributeType.MAPPED_ADDRESS; value: TransportAddress }
  | { type: AttributeType.XOR_MAPPED_ADDRESS; value: TransportAddress }
  | { type: AttributeType.XOR_PEER_ADDRESS; value: TransportAddress }
  | { type: AttributeType.XOR_RELAYED_ADDRESS; value: TransportAddress }
  | { type: AttributeType.ALTERNATE_SERVER; value: TransportAddress }
  | { type: AttributeType.USERNAME; value: string }
  | { type: AttributeType.REALM; value: string }
  | { type: AttributeType.NONCE; value: string }
  | { type: AttributeType.SOFTWARE; value: string }
  | { type: AttributeType.ALTERNATE_DOMAIN; value: string }
  | { type: AttributeType.USERHASH; value: Buffer }
  | { type: AttributeType.MESSAGE_INTEGRITY; value: Buffer }
  | { type: AttributeType.MESSAGE_INTEGRITY_SHA256; value: Buffer }
  | { type: AttributeType.PASSWORD_ALGORITHM; value: PasswordAlgorithmEntry }
  | { type: AttributeType.PASSWORD_ALGORITHMS; value: PasswordAlgorithmEntry[] }
  | { type: AttributeType.ERROR_CODE; value: { code: number; reason: string } }
  | { type: AttributeType.UNKNOWN_ATTRIBUTES; value: number[] }
  | { type: AttributeType.CHANNEL_NUMBER; value: number }
  | { type: AttributeType.LIFETIME; value: number }
  | { type: AttributeType.DATA; value: Buffer }
  | { type: AttributeType.REQUESTED_ADDRESS_FAMILY; value: AddressFamily }
  | { type: AttributeType.ADDITIONAL_ADDRESS_FAMILY; value: AddressFamily }
  | {
      type: AttributeType.ADDRESS_ERROR_CODE;
      value: { family: AddressFamily; code: number; reason: string };
    }
  | { type: AttributeType.EVEN_PORT; value: { reserveNext: boolean } }
  | { type: AttributeType.REQUESTED_TRANSPORT; value: number }
  | { type: AttributeType.DONT_FRAGMENT }
  | { type: AttributeType.RESERVATION_TOKEN; value: Buffer }
  | { type: AttributeType.FINGERPRINT; value: number };

export type StunAttribute = KnownStunAttribute | UnknownStunAttribute;

export interface DecodedAttributeEntry {
  attribute: StunAttribute;
  /** Byte offset of this attribute's 4-byte TLV header from the start of the STUN packet. */
  offset: number;
  /** Unpadded value length declared in the TLV header. */
  length: number;
  /** Raw unpadded value slice. */
  rawValue: Buffer;
}

export interface DecodeAttributesResult {
  attributes: StunAttribute[];
  entries: DecodedAttributeEntry[];
  /** Unknown attributes in the comprehension-required range (0x0000..0x7FFF). */
  unknownRequiredAttributes: number[];
  messageIntegrityOffset?: number;
  messageIntegrityValue?: Buffer;
  messageIntegritySha256Offset?: number;
  messageIntegritySha256Value?: Buffer;
  fingerprintOffset?: number;
  fingerprintValue?: number;
}

/**
 * Pads a TLV attribute buffer to a 4-byte boundary with zero bytes (RFC 8489 §14).
 */
export function encodeTlv(type: number, value: Buffer): Buffer {
  if (value.length > 0xffff) {
    throw new StunProtocolError(`Attribute 0x${type.toString(16)} value exceeds 65535 bytes`);
  }
  const padLen = (4 - (value.length % 4)) % 4;
  const out = Buffer.alloc(4 + value.length + padLen);
  out.writeUInt16BE(type, 0);
  out.writeUInt16BE(value.length, 2);
  value.copy(out, 4);
  return out;
}

function encodePasswordAlgorithmEntry(entry: PasswordAlgorithmEntry): Buffer {
  const padLen = (4 - (entry.parameters.length % 4)) % 4;
  const buf = Buffer.alloc(4 + entry.parameters.length + padLen);
  buf.writeUInt16BE(entry.algorithm, 0);
  buf.writeUInt16BE(entry.parameters.length, 2);
  entry.parameters.copy(buf, 4);
  return buf;
}

function encodeErrorCodeValue(code: number, reason: string): Buffer {
  if (!Number.isInteger(code) || code < 300 || code > 699) {
    throw new StunProtocolError(`Invalid STUN error code: ${code}`);
  }
  const errorClass = Math.floor(code / 100);
  const errorNumber = code % 100;
  const reasonBuf = Buffer.from(reason, 'utf8');
  if (reasonBuf.length > 763) {
    throw new StunProtocolError(`ERROR-CODE reason phrase exceeds 763 UTF-8 bytes`);
  }
  const buf = Buffer.alloc(4 + reasonBuf.length);
  buf.writeUInt16BE(0, 0);
  buf[2] = errorClass & 0x07;
  buf[3] = errorNumber;
  reasonBuf.copy(buf, 4);
  return buf;
}

function encodeAddressFamilyValue(family: AddressFamily): Buffer {
  if (family !== AddressFamily.IPv4 && family !== AddressFamily.IPv6) {
    throw new StunProtocolError(`Invalid address family: 0x${Number(family).toString(16)}`);
  }
  const buf = Buffer.alloc(4, 0);
  buf[0] = family;
  return buf;
}

/**
 * Encodes a single typed STUN/TURN attribute into a 4-byte-aligned TLV buffer.
 */
export function encodeAttribute(attr: StunAttribute, transactionId: Buffer): Buffer {
  if ('rawValue' in attr) {
    return encodeTlv(attr.type, attr.rawValue);
  }

  switch (attr.type) {
    case AttributeType.MAPPED_ADDRESS:
    case AttributeType.ALTERNATE_SERVER:
      return encodeTlv(attr.type, encodeAddress(attr.value));

    case AttributeType.XOR_MAPPED_ADDRESS:
    case AttributeType.XOR_PEER_ADDRESS:
    case AttributeType.XOR_RELAYED_ADDRESS:
      return encodeTlv(attr.type, encodeXorAddress(attr.value, transactionId));

    case AttributeType.USERNAME:
    case AttributeType.REALM:
    case AttributeType.NONCE:
    case AttributeType.SOFTWARE:
    case AttributeType.ALTERNATE_DOMAIN:
      return encodeTlv(attr.type, Buffer.from(attr.value, 'utf8'));

    case AttributeType.USERHASH:
      if (attr.value.length !== 32) {
        throw new StunProtocolError(`USERHASH must be 32 bytes, got ${attr.value.length}`);
      }
      return encodeTlv(attr.type, attr.value);

    case AttributeType.MESSAGE_INTEGRITY:
      if (attr.value.length !== 20) {
        throw new StunProtocolError(
          `MESSAGE-INTEGRITY must be 20 bytes, got ${attr.value.length}`,
        );
      }
      return encodeTlv(attr.type, attr.value);

    case AttributeType.MESSAGE_INTEGRITY_SHA256:
      if (attr.value.length < 16 || attr.value.length > 32 || attr.value.length % 4 !== 0) {
        throw new StunProtocolError(
          `MESSAGE-INTEGRITY-SHA256 must be 16..32 bytes (multiple of 4), got ${attr.value.length}`,
        );
      }
      return encodeTlv(attr.type, attr.value);

    case AttributeType.PASSWORD_ALGORITHM:
      return encodeTlv(attr.type, encodePasswordAlgorithmEntry(attr.value));

    case AttributeType.PASSWORD_ALGORITHMS: {
      const parts = attr.value.map(encodePasswordAlgorithmEntry);
      return encodeTlv(attr.type, Buffer.concat(parts));
    }

    case AttributeType.ERROR_CODE:
      return encodeTlv(attr.type, encodeErrorCodeValue(attr.value.code, attr.value.reason));

    case AttributeType.UNKNOWN_ATTRIBUTES: {
      const buf = Buffer.alloc(attr.value.length * 2);
      for (let i = 0; i < attr.value.length; i++) {
        buf.writeUInt16BE(attr.value[i], i * 2);
      }
      return encodeTlv(attr.type, buf);
    }

    case AttributeType.CHANNEL_NUMBER: {
      const buf = Buffer.alloc(4, 0);
      buf.writeUInt16BE(attr.value, 0);
      return encodeTlv(attr.type, buf);
    }

    case AttributeType.LIFETIME: {
      const buf = Buffer.alloc(4);
      buf.writeUInt32BE(attr.value >>> 0, 0);
      return encodeTlv(attr.type, buf);
    }

    case AttributeType.DATA:
      return encodeTlv(attr.type, attr.value);

    case AttributeType.REQUESTED_ADDRESS_FAMILY:
    case AttributeType.ADDITIONAL_ADDRESS_FAMILY:
      return encodeTlv(attr.type, encodeAddressFamilyValue(attr.value));

    case AttributeType.ADDRESS_ERROR_CODE: {
      const base = encodeErrorCodeValue(attr.value.code, attr.value.reason);
      base[0] = attr.value.family;
      return encodeTlv(attr.type, base);
    }

    case AttributeType.EVEN_PORT: {
      const buf = Buffer.from([attr.value.reserveNext ? 0x80 : 0x00]);
      return encodeTlv(attr.type, buf);
    }

    case AttributeType.REQUESTED_TRANSPORT: {
      const buf = Buffer.alloc(4, 0);
      buf[0] = attr.value & 0xff;
      return encodeTlv(attr.type, buf);
    }

    case AttributeType.DONT_FRAGMENT:
      return encodeTlv(attr.type, Buffer.alloc(0));

    case AttributeType.RESERVATION_TOKEN:
      if (attr.value.length !== 8) {
        throw new StunProtocolError(
          `RESERVATION-TOKEN must be 8 bytes, got ${attr.value.length}`,
        );
      }
      return encodeTlv(attr.type, attr.value);

    case AttributeType.FINGERPRINT: {
      const buf = Buffer.alloc(4);
      buf.writeUInt32BE(attr.value >>> 0, 0);
      return encodeTlv(attr.type, buf);
    }

    default:
      throw new StunProtocolError(`Cannot encode unknown attribute format for type 0x${(attr as { type: number }).type.toString(16)}`);
  }
}

function decodePasswordAlgorithmList(raw: Buffer): PasswordAlgorithmEntry[] {
  const entries: PasswordAlgorithmEntry[] = [];
  let offset = 0;
  while (offset < raw.length) {
    if (offset + 4 > raw.length) {
      throw new StunProtocolError('Truncated PASSWORD-ALGORITHMS entry');
    }
    const algorithm = raw.readUInt16BE(offset);
    const paramLen = raw.readUInt16BE(offset + 2);
    const paddedParamLen = paramLen + ((4 - (paramLen % 4)) % 4);
    if (offset + 4 + paddedParamLen > raw.length) {
      throw new StunProtocolError('Truncated PASSWORD-ALGORITHMS parameters');
    }
    const parameters = Buffer.from(raw.subarray(offset + 4, offset + 4 + paramLen));
    entries.push({ algorithm, parameters });
    offset += 4 + paddedParamLen;
  }
  return entries;
}

function decodeSingleAttribute(
  type: number,
  rawValue: Buffer,
  transactionId: Buffer,
): { attribute: StunAttribute; isUnknown: boolean } {
  switch (type) {
    case AttributeType.MAPPED_ADDRESS:
      return {
        attribute: { type: AttributeType.MAPPED_ADDRESS, value: decodeAddress(rawValue) },
        isUnknown: false,
      };
    case AttributeType.ALTERNATE_SERVER:
      return {
        attribute: { type: AttributeType.ALTERNATE_SERVER, value: decodeAddress(rawValue) },
        isUnknown: false,
      };
    case AttributeType.XOR_MAPPED_ADDRESS:
      return {
        attribute: {
          type: AttributeType.XOR_MAPPED_ADDRESS,
          value: decodeXorAddress(rawValue, transactionId),
        },
        isUnknown: false,
      };
    case AttributeType.XOR_PEER_ADDRESS:
      return {
        attribute: {
          type: AttributeType.XOR_PEER_ADDRESS,
          value: decodeXorAddress(rawValue, transactionId),
        },
        isUnknown: false,
      };
    case AttributeType.XOR_RELAYED_ADDRESS:
      return {
        attribute: {
          type: AttributeType.XOR_RELAYED_ADDRESS,
          value: decodeXorAddress(rawValue, transactionId),
        },
        isUnknown: false,
      };
    case AttributeType.USERNAME:
      return {
        attribute: { type: AttributeType.USERNAME, value: rawValue.toString('utf8') },
        isUnknown: false,
      };
    case AttributeType.REALM:
      return {
        attribute: { type: AttributeType.REALM, value: rawValue.toString('utf8') },
        isUnknown: false,
      };
    case AttributeType.NONCE:
      return {
        attribute: { type: AttributeType.NONCE, value: rawValue.toString('utf8') },
        isUnknown: false,
      };
    case AttributeType.SOFTWARE:
      return {
        attribute: { type: AttributeType.SOFTWARE, value: rawValue.toString('utf8') },
        isUnknown: false,
      };
    case AttributeType.ALTERNATE_DOMAIN:
      return {
        attribute: { type: AttributeType.ALTERNATE_DOMAIN, value: rawValue.toString('utf8') },
        isUnknown: false,
      };
    case AttributeType.USERHASH:
      if (rawValue.length !== 32) {
        throw new StunProtocolError(`Invalid USERHASH length: ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.USERHASH, value: Buffer.from(rawValue) },
        isUnknown: false,
      };
    case AttributeType.MESSAGE_INTEGRITY:
      if (rawValue.length !== 20) {
        throw new StunProtocolError(`Invalid MESSAGE-INTEGRITY length: ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.MESSAGE_INTEGRITY, value: Buffer.from(rawValue) },
        isUnknown: false,
      };
    case AttributeType.MESSAGE_INTEGRITY_SHA256:
      if (rawValue.length < 16 || rawValue.length > 32 || rawValue.length % 4 !== 0) {
        throw new StunProtocolError(`Invalid MESSAGE-INTEGRITY-SHA256 length: ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.MESSAGE_INTEGRITY_SHA256, value: Buffer.from(rawValue) },
        isUnknown: false,
      };
    case AttributeType.PASSWORD_ALGORITHM: {
      if (rawValue.length < 4) {
        throw new StunProtocolError('PASSWORD-ALGORITHM too short');
      }
      const algorithm = rawValue.readUInt16BE(0);
      const paramLen = rawValue.readUInt16BE(2);
      if (4 + paramLen > rawValue.length) {
        throw new StunProtocolError('PASSWORD-ALGORITHM parameters truncated');
      }
      return {
        attribute: {
          type: AttributeType.PASSWORD_ALGORITHM,
          value: {
            algorithm,
            parameters: Buffer.from(rawValue.subarray(4, 4 + paramLen)),
          },
        },
        isUnknown: false,
      };
    }
    case AttributeType.PASSWORD_ALGORITHMS:
      return {
        attribute: {
          type: AttributeType.PASSWORD_ALGORITHMS,
          value: decodePasswordAlgorithmList(rawValue),
        },
        isUnknown: false,
      };
    case AttributeType.ERROR_CODE: {
      if (rawValue.length < 4) {
        throw new StunProtocolError(`ERROR-CODE too short: ${rawValue.length}`);
      }
      const errorClass = rawValue[2] & 0x07;
      const errorNumber = rawValue[3];
      const code = errorClass * 100 + errorNumber;
      const reason = rawValue.subarray(4).toString('utf8');
      return {
        attribute: { type: AttributeType.ERROR_CODE, value: { code, reason } },
        isUnknown: false,
      };
    }
    case AttributeType.UNKNOWN_ATTRIBUTES: {
      if (rawValue.length % 2 !== 0) {
        throw new StunProtocolError(
          `UNKNOWN-ATTRIBUTES length must be even, got ${rawValue.length}`,
        );
      }
      const types: number[] = [];
      for (let i = 0; i < rawValue.length; i += 2) {
        types.push(rawValue.readUInt16BE(i));
      }
      return {
        attribute: { type: AttributeType.UNKNOWN_ATTRIBUTES, value: types },
        isUnknown: false,
      };
    }
    case AttributeType.CHANNEL_NUMBER:
      if (rawValue.length !== 4) {
        throw new StunProtocolError(`CHANNEL-NUMBER must be 4 bytes, got ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.CHANNEL_NUMBER, value: rawValue.readUInt16BE(0) },
        isUnknown: false,
      };
    case AttributeType.LIFETIME:
      if (rawValue.length !== 4) {
        throw new StunProtocolError(`LIFETIME must be 4 bytes, got ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.LIFETIME, value: rawValue.readUInt32BE(0) },
        isUnknown: false,
      };
    case AttributeType.DATA:
      return {
        attribute: { type: AttributeType.DATA, value: Buffer.from(rawValue) },
        isUnknown: false,
      };
    case AttributeType.REQUESTED_ADDRESS_FAMILY: {
      if (rawValue.length !== 4) {
        throw new StunProtocolError(
          `REQUESTED-ADDRESS-FAMILY must be 4 bytes, got ${rawValue.length}`,
        );
      }
      return {
        attribute: {
          type: AttributeType.REQUESTED_ADDRESS_FAMILY,
          value: rawValue[0] as AddressFamily,
        },
        isUnknown: false,
      };
    }
    case AttributeType.ADDITIONAL_ADDRESS_FAMILY: {
      if (rawValue.length !== 4) {
        throw new StunProtocolError(
          `ADDITIONAL-ADDRESS-FAMILY must be 4 bytes, got ${rawValue.length}`,
        );
      }
      return {
        attribute: {
          type: AttributeType.ADDITIONAL_ADDRESS_FAMILY,
          value: rawValue[0] as AddressFamily,
        },
        isUnknown: false,
      };
    }
    case AttributeType.ADDRESS_ERROR_CODE: {
      if (rawValue.length < 4) {
        throw new StunProtocolError(`ADDRESS-ERROR-CODE too short: ${rawValue.length}`);
      }
      const family = rawValue[0] as AddressFamily;
      const code = (rawValue[2] & 0x07) * 100 + rawValue[3];
      const reason = rawValue.subarray(4).toString('utf8');
      return {
        attribute: {
          type: AttributeType.ADDRESS_ERROR_CODE,
          value: { family, code, reason },
        },
        isUnknown: false,
      };
    }
    case AttributeType.EVEN_PORT:
      if (rawValue.length !== 1) {
        throw new StunProtocolError(`EVEN-PORT must be 1 byte, got ${rawValue.length}`);
      }
      return {
        attribute: {
          type: AttributeType.EVEN_PORT,
          value: { reserveNext: (rawValue[0] & 0x80) !== 0 },
        },
        isUnknown: false,
      };
    case AttributeType.REQUESTED_TRANSPORT:
      if (rawValue.length !== 4) {
        throw new StunProtocolError(`REQUESTED-TRANSPORT must be 4 bytes, got ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.REQUESTED_TRANSPORT, value: rawValue[0] },
        isUnknown: false,
      };
    case AttributeType.DONT_FRAGMENT:
      if (rawValue.length !== 0) {
        throw new StunProtocolError(`DONT-FRAGMENT must be 0 bytes, got ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.DONT_FRAGMENT },
        isUnknown: false,
      };
    case AttributeType.RESERVATION_TOKEN:
      if (rawValue.length !== 8) {
        throw new StunProtocolError(`RESERVATION-TOKEN must be 8 bytes, got ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.RESERVATION_TOKEN, value: Buffer.from(rawValue) },
        isUnknown: false,
      };
    case AttributeType.FINGERPRINT:
      if (rawValue.length !== 4) {
        throw new StunProtocolError(`FINGERPRINT must be 4 bytes, got ${rawValue.length}`);
      }
      return {
        attribute: { type: AttributeType.FINGERPRINT, value: rawValue.readUInt32BE(0) },
        isUnknown: false,
      };
    default:
      return {
        attribute: { type, rawValue: Buffer.from(rawValue) },
        isUnknown: true,
      };
  }
}

/**
 * Decodes STUN/TURN attributes from a complete packet buffer starting at byte 20.
 *
 * Enforces RFC 8489 §14.5/§14.6:
 * - After MESSAGE-INTEGRITY, only MESSAGE-INTEGRITY-SHA256 and FINGERPRINT are parsed.
 * - After MESSAGE-INTEGRITY-SHA256, only FINGERPRINT is parsed.
 * - After FINGERPRINT, all remaining attributes are ignored.
 * - Unknown comprehension-required attributes (0x0000..0x7FFF) appearing before
 *   MESSAGE-INTEGRITY / MESSAGE-INTEGRITY-SHA256 are collected for 420 responses.
 */
export function decodeAttributes(
  rawPacket: Buffer,
  bodyLength: number,
  transactionId: Buffer,
): DecodeAttributesResult {
  const endOffset = STUN_HEADER_LENGTH + bodyLength;
  if (endOffset > rawPacket.length) {
    throw new StunProtocolError(
      `STUN message length ${bodyLength} exceeds packet length ${rawPacket.length - STUN_HEADER_LENGTH}`,
    );
  }

  const attributes: StunAttribute[] = [];
  const entries: DecodedAttributeEntry[] = [];
  const unknownRequiredAttributes: number[] = [];

  let offset = STUN_HEADER_LENGTH;
  let seenMi = false;
  let seenMiSha256 = false;
  let seenFingerprint = false;

  let messageIntegrityOffset: number | undefined;
  let messageIntegrityValue: Buffer | undefined;
  let messageIntegritySha256Offset: number | undefined;
  let messageIntegritySha256Value: Buffer | undefined;
  let fingerprintOffset: number | undefined;
  let fingerprintValue: number | undefined;

  while (offset < endOffset) {
    if (offset + 4 > endOffset) {
      throw new StunProtocolError(`Truncated STUN attribute header at offset ${offset}`);
    }
    const attrType = rawPacket.readUInt16BE(offset);
    const attrLen = rawPacket.readUInt16BE(offset + 2);
    const padLen = (4 - (attrLen % 4)) % 4;
    const nextOffset = offset + 4 + attrLen + padLen;
    if (nextOffset > endOffset) {
      throw new StunProtocolError(
        `Truncated STUN attribute 0x${attrType.toString(16)} at offset ${offset} (declared length ${attrLen})`,
      );
    }

    const rawValue = rawPacket.subarray(offset + 4, offset + 4 + attrLen);

    // RFC 8489 ordering enforcement
    if (seenFingerprint) {
      offset = nextOffset;
      continue;
    }
    if (seenMiSha256 && attrType !== AttributeType.FINGERPRINT) {
      offset = nextOffset;
      continue;
    }
    if (
      seenMi &&
      attrType !== AttributeType.MESSAGE_INTEGRITY_SHA256 &&
      attrType !== AttributeType.FINGERPRINT
    ) {
      offset = nextOffset;
      continue;
    }

    const { attribute, isUnknown } = decodeSingleAttribute(attrType, rawValue, transactionId);

    if (attrType === AttributeType.MESSAGE_INTEGRITY) {
      seenMi = true;
      if (messageIntegrityOffset === undefined) {
        messageIntegrityOffset = offset;
        messageIntegrityValue = Buffer.from(rawValue);
      }
    } else if (attrType === AttributeType.MESSAGE_INTEGRITY_SHA256) {
      seenMiSha256 = true;
      if (messageIntegritySha256Offset === undefined) {
        messageIntegritySha256Offset = offset;
        messageIntegritySha256Value = Buffer.from(rawValue);
      }
    } else if (attrType === AttributeType.FINGERPRINT) {
      seenFingerprint = true;
      if (fingerprintOffset === undefined) {
        fingerprintOffset = offset;
        fingerprintValue = rawValue.readUInt32BE(0);
      }
    } else if (isUnknown && isComprehensionRequired(attrType)) {
      if (!unknownRequiredAttributes.includes(attrType)) {
        unknownRequiredAttributes.push(attrType);
      }
    }

    attributes.push(attribute);
    entries.push({ attribute, offset, length: attrLen, rawValue: Buffer.from(rawValue) });
    offset = nextOffset;
  }

  return {
    attributes,
    entries,
    unknownRequiredAttributes,
    messageIntegrityOffset,
    messageIntegrityValue,
    messageIntegritySha256Offset,
    messageIntegritySha256Value,
    fingerprintOffset,
    fingerprintValue,
  };
}

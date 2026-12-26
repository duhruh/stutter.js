import {
  CHANNEL_DATA_HEADER_LENGTH,
  CHANNEL_NUMBER_MAX,
  CHANNEL_NUMBER_MAX_RFC5766,
  CHANNEL_NUMBER_MIN,
  StunProtocolError,
} from './constants.js';

export interface ChannelDataMessage {
  channelNumber: number;
  length: number;
  data: Buffer;
}

/**
 * Checks whether a buffer starts with a ChannelData message (RFC 8656 §12.4).
 * ChannelData messages have their first 2 bits equal to 01 (first byte in 0x40..0x7F).
 */
export function isChannelData(buf: Buffer): boolean {
  if (buf.length < CHANNEL_DATA_HEADER_LENGTH) {
    return false;
  }
  return (buf[0] & 0xc0) === 0x40;
}

/**
 * Validates whether a channel number is within the allowed range.
 * RFC 8656 §12 restricts channels to 0x4000..0x4FFF; RFC 5766 allowed 0x4000..0x7FFE.
 */
export function isValidChannelNumber(channelNumber: number, allowRfc5766Range = false): boolean {
  const max = allowRfc5766Range ? CHANNEL_NUMBER_MAX_RFC5766 : CHANNEL_NUMBER_MAX;
  return Number.isInteger(channelNumber) && channelNumber >= CHANNEL_NUMBER_MIN && channelNumber <= max;
}

/**
 * Encodes a TURN ChannelData message (RFC 8656 §12.4).
 * Over stream transports (TCP/TLS), padTo4 MUST be true so messages are aligned to 4 bytes.
 */
export function encodeChannelData(channelNumber: number, data: Buffer, padTo4 = false): Buffer {
  if (channelNumber < CHANNEL_NUMBER_MIN || channelNumber > CHANNEL_NUMBER_MAX_RFC5766) {
    throw new StunProtocolError(
      `Channel number 0x${channelNumber.toString(16)} out of valid range`,
    );
  }
  if (data.length > 0xffff) {
    throw new StunProtocolError(`ChannelData payload exceeds 65535 bytes: ${data.length}`);
  }
  const padLen = padTo4 ? (4 - (data.length % 4)) % 4 : 0;
  const out = Buffer.alloc(CHANNEL_DATA_HEADER_LENGTH + data.length + padLen);
  out.writeUInt16BE(channelNumber, 0);
  out.writeUInt16BE(data.length, 2);
  data.copy(out, CHANNEL_DATA_HEADER_LENGTH);
  return out;
}

/**
 * Decodes a TURN ChannelData message (RFC 8656 §12.4).
 */
export function decodeChannelData(buf: Buffer, isStream = false): ChannelDataMessage {
  if (buf.length < CHANNEL_DATA_HEADER_LENGTH) {
    throw new StunProtocolError(
      `ChannelData message too short: expected >= ${CHANNEL_DATA_HEADER_LENGTH} bytes, got ${buf.length}`,
    );
  }
  if ((buf[0] & 0xc0) !== 0x40) {
    throw new StunProtocolError(
      `Invalid ChannelData leading bits: 0x${buf[0].toString(16)} (top 2 bits must be 01)`,
    );
  }
  const channelNumber = buf.readUInt16BE(0);
  const length = buf.readUInt16BE(2);
  const expectedTotal = isStream
    ? CHANNEL_DATA_HEADER_LENGTH + ((length + 3) & ~3)
    : CHANNEL_DATA_HEADER_LENGTH + length;
  if (buf.length < expectedTotal) {
    throw new StunProtocolError(
      `Incomplete ChannelData message: expected ${expectedTotal} bytes, got ${buf.length}`,
    );
  }
  const data = Buffer.from(buf.subarray(CHANNEL_DATA_HEADER_LENGTH, CHANNEL_DATA_HEADER_LENGTH + length));
  return { channelNumber, length, data };
}

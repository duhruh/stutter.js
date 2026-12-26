import {
  CHANNEL_DATA_HEADER_LENGTH,
  DEFAULT_MAX_STUN_MESSAGE_SIZE,
  STUN_HEADER_LENGTH,
  STUN_MAGIC_COOKIE,
} from './constants.js';

export type FramedPacket =
  | { kind: 'stun'; data: Buffer }
  | { kind: 'channel'; data: Buffer };

export class FramingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FramingError';
  }
}

export interface StreamFramerOptions {
  /** Maximum permitted framed payload size in bytes (default: 65535). */
  maxMessageSize?: number;
  /** Whether to accept TURN ChannelData frames on this stream (default: true). */
  allowChannelData?: boolean;
}

/**
 * Incremental frame splitter for STUN and TURN ChannelData messages over
 * byte-stream transports (TCP and TLS) per RFC 8489 §6.2 and RFC 8656 §12.5.
 */
export class StreamFramer {
  private buffer: Buffer = Buffer.alloc(0);
  private readonly maxMessageSize: number;
  private readonly allowChannelData: boolean;

  constructor(options: StreamFramerOptions = {}) {
    this.maxMessageSize = options.maxMessageSize ?? DEFAULT_MAX_STUN_MESSAGE_SIZE;
    this.allowChannelData = options.allowChannelData ?? true;
  }

  /**
   * Feeds newly received bytes into the framer and returns all complete frames
   * extracted from the buffer. Throws `FramingError` on invalid framing.
   */
  push(chunk: Buffer): FramedPacket[] {
    if (chunk.length === 0) {
      return [];
    }
    this.buffer = this.buffer.length === 0 ? Buffer.from(chunk) : Buffer.concat([this.buffer, chunk]);
    const frames: FramedPacket[] = [];

    while (this.buffer.length > 0) {
      const topTwoBits = this.buffer[0] & 0xc0;

      if (topTwoBits === 0x00) {
        // STUN message: 20-byte header + message length (multiple of 4)
        if (this.buffer.length < STUN_HEADER_LENGTH) {
          break;
        }
        const msgLength = this.buffer.readUInt16BE(2);
        const magicCookie = this.buffer.readUInt32BE(4);
        if (magicCookie !== STUN_MAGIC_COOKIE) {
          throw new FramingError(
            `Invalid STUN magic cookie on stream: 0x${magicCookie.toString(16).padStart(8, '0')}`,
          );
        }
        if ((msgLength & 0x03) !== 0) {
          throw new FramingError(`STUN message length ${msgLength} on stream is not a multiple of 4`);
        }
        if (msgLength > this.maxMessageSize) {
          throw new FramingError(
            `STUN message length ${msgLength} exceeds maximum ${this.maxMessageSize}`,
          );
        }
        const totalLength = STUN_HEADER_LENGTH + msgLength;
        if (this.buffer.length < totalLength) {
          break;
        }
        frames.push({
          kind: 'stun',
          data: Buffer.from(this.buffer.subarray(0, totalLength)),
        });
        this.buffer = this.buffer.subarray(totalLength);
      } else if (topTwoBits === 0x40 && this.allowChannelData) {
        // TURN ChannelData over stream: 4-byte header + length padded to multiple of 4
        if (this.buffer.length < CHANNEL_DATA_HEADER_LENGTH) {
          break;
        }
        const payloadLength = this.buffer.readUInt16BE(2);
        if (payloadLength > this.maxMessageSize) {
          throw new FramingError(
            `ChannelData length ${payloadLength} exceeds maximum ${this.maxMessageSize}`,
          );
        }
        const paddedPayloadLength = (payloadLength + 3) & ~3;
        const totalLength = CHANNEL_DATA_HEADER_LENGTH + paddedPayloadLength;
        if (this.buffer.length < totalLength) {
          break;
        }
        frames.push({
          kind: 'channel',
          data: Buffer.from(this.buffer.subarray(0, totalLength)),
        });
        this.buffer = this.buffer.subarray(totalLength);
      } else {
        throw new FramingError(
          `Unexpected framing byte 0x${this.buffer[0].toString(16).padStart(2, '0')} on stream`,
        );
      }
    }

    // Release retained backing memory once buffer drains completely.
    if (this.buffer.length === 0) {
      this.buffer = Buffer.alloc(0);
    }

    return frames;
  }

  get bufferedBytes(): number {
    return this.buffer.length;
  }

  reset(): void {
    this.buffer = Buffer.alloc(0);
  }
}

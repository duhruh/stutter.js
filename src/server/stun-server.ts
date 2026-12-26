import { EventEmitter } from 'node:events';
import {
  AttributeType,
  DEFAULT_SOFTWARE,
  DEFAULT_STUN_PORT,
  DEFAULT_TRANSACTION_CACHE_TTL_MS,
  MessageClass,
  StunErrorCode,
  StunMethod,
} from '../protocol/constants.js';
import { TransportAddress } from '../protocol/address.js';
import { verifyFingerprint } from '../protocol/crypto.js';
import {
  StunMessage,
  buildErrorResponse,
  buildSuccessResponse,
  decodeStunMessage,
  isStunMessage,
} from '../protocol/message.js';
import { StunAttribute } from '../protocol/attributes.js';
import { AuthConfig, Authenticator } from '../auth/authenticator.js';
import {
  BoundAddressInfo,
  ClientContext,
  TlsConfig,
  TransportManager,
} from './transport.js';
import { TransactionCache } from './transaction-cache.js';

export interface StunServerOptions {
  /** Bind address (default: '0.0.0.0'). */
  host?: string;
  /** Listen port for UDP and TCP (default: 3478). */
  port?: number;
  /** Enable UDP listener (default: true). */
  udp?: boolean;
  /** Enable TCP listener (default: true). */
  tcp?: boolean;
  /** Enable dual-stack/separate IPv6 UDP listener (default: false). */
  ipv6?: boolean;
  /** IPv6 bind address when ipv6 is true (default: '::'). */
  ipv6Host?: string;
  /** IPv6 bind port when ipv6 is true (default: same as UDP port). */
  ipv6Port?: number;
  /** Optional TLS configuration (STUNS, default port 5349). */
  tls?: TlsConfig;
  /** Authentication configuration (default: { mode: 'none' }). */
  auth?: AuthConfig;
  /** Include SOFTWARE attribute in responses; set to false/empty string to omit (default: 'stutter.js/1.0.0'). */
  software?: string | false;
  /** Include FINGERPRINT attribute in responses (default: false). */
  fingerprint?: boolean;
  /** Also include legacy RFC 3489 MAPPED-ADDRESS alongside XOR-MAPPED-ADDRESS (default: false). */
  includeMappedAddress?: boolean;
  /** Redirect incoming Binding requests with 300 Try Alternate to this server address. */
  alternateServer?: TransportAddress;
  /** UDP response cache TTL in milliseconds (default: 40000). */
  transactionCacheTtlMs?: number;
}

/**
 * RFC 8489 (and RFC 5389) compliant STUN server supporting UDP, TCP, TLS, and IPv6.
 */
export class StunServer extends EventEmitter {
  readonly options: StunServerOptions;
  readonly authenticator: Authenticator;
  private readonly software: string | undefined;
  private readonly fingerprint: boolean;
  private readonly includeMappedAddress: boolean;
  private readonly alternateServer?: TransportAddress;
  private readonly transport: TransportManager;
  private readonly txCache: TransactionCache;

  constructor(options: StunServerOptions = {}) {
    super();
    this.options = options;
    this.authenticator = new Authenticator(options.auth ?? { mode: 'none' });
    this.software =
      options.software === false
        ? undefined
        : options.software !== undefined
          ? options.software || undefined
          : DEFAULT_SOFTWARE;
    this.fingerprint = options.fingerprint ?? false;
    this.includeMappedAddress = options.includeMappedAddress ?? false;
    this.alternateServer = options.alternateServer;
    this.txCache = new TransactionCache({
      ttlMs: options.transactionCacheTtlMs ?? DEFAULT_TRANSACTION_CACHE_TTL_MS,
    });

    this.transport = new TransportManager({
      host: options.host,
      port: options.port ?? DEFAULT_STUN_PORT,
      udp: options.udp ?? true,
      tcp: options.tcp ?? true,
      ipv6: options.ipv6 ?? false,
      ipv6Host: options.ipv6Host,
      ipv6Port: options.ipv6Port,
      tls: options.tls,
      allowChannelData: false,
      onPacket: (data, _kind, client) => {
        void this.handlePacket(data, client);
      },
      onError: (err) => {
        this.emit('error', err);
      },
    });
  }

  get addresses(): BoundAddressInfo {
    return this.transport.addresses;
  }

  async listen(): Promise<BoundAddressInfo> {
    const info = await this.transport.listen();
    this.emit('listening', info);
    return info;
  }

  async close(): Promise<void> {
    this.txCache.close();
    await this.transport.close();
    this.emit('close');
  }

  private sendResponse(client: ClientContext, msg: StunMessage, response: Buffer): void {
    if (client.transport === 'udp') {
      this.txCache.set(client.fiveTupleKey, msg.transactionId, response);
    }
    client.send(response);
  }

  private baseAttributes(): StunAttribute[] {
    return this.software ? [{ type: AttributeType.SOFTWARE, value: this.software }] : [];
  }

  private async handlePacket(data: Buffer, client: ClientContext): Promise<void> {
    if (!isStunMessage(data)) {
      return;
    }

    let msg: StunMessage;
    try {
      msg = decodeStunMessage(data);
    } catch {
      // Malformed packets are silently discarded per RFC 8489 §6.3.1
      return;
    }

    // Validate FINGERPRINT if present; silently discard on mismatch (RFC 8489 §14.7)
    if (msg.fingerprintOffset !== undefined) {
      if (!verifyFingerprint(msg.raw, msg.fingerprintOffset)) {
        return;
      }
    }

    // Servers ignore incoming responses and error responses
    if (
      msg.messageClass === MessageClass.SUCCESS_RESPONSE ||
      msg.messageClass === MessageClass.ERROR_RESPONSE
    ) {
      return;
    }

    if (msg.messageClass === MessageClass.INDICATION) {
      if (msg.method === StunMethod.BINDING) {
        this.emit('indication', msg, client);
      }
      return;
    }

    // Request handling: check UDP transaction cache first
    if (client.transport === 'udp') {
      const cached = this.txCache.get(client.fiveTupleKey, msg.transactionId);
      if (cached) {
        client.send(cached);
        return;
      }
    }

    if (msg.method !== StunMethod.BINDING) {
      // Unsupported STUN method -> 400 Bad Request
      const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
        extraAttributes: this.baseAttributes(),
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // Authenticate request if server has auth enabled
    const authResult = await this.authenticator.authenticate(msg, client.remote.address);
    if (!authResult.ok) {
      const errResp = buildErrorResponse(msg, authResult.code, {
        extraAttributes: [...authResult.challengeAttributes, ...this.baseAttributes()],
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // Reject unknown comprehension-required attributes with 420 Unknown Attribute
    if (msg.unknownRequiredAttributes.length > 0) {
      const errResp = buildErrorResponse(msg, StunErrorCode.UNKNOWN_ATTRIBUTE, {
        extraAttributes: [
          { type: AttributeType.UNKNOWN_ATTRIBUTES, value: msg.unknownRequiredAttributes },
          ...this.baseAttributes(),
        ],
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // Optional redirection with 300 Try Alternate
    if (this.alternateServer) {
      const errResp = buildErrorResponse(msg, StunErrorCode.TRY_ALTERNATE, {
        extraAttributes: [
          { type: AttributeType.ALTERNATE_SERVER, value: this.alternateServer },
          ...this.baseAttributes(),
        ],
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // Build Binding Success Response (RFC 8489 §6.3.1.2)
    const attrs: StunAttribute[] = [
      { type: AttributeType.XOR_MAPPED_ADDRESS, value: client.remote },
    ];
    if (this.includeMappedAddress) {
      attrs.push({ type: AttributeType.MAPPED_ADDRESS, value: client.remote });
    }
    attrs.push(...this.baseAttributes());

    const response = buildSuccessResponse(msg, attrs, {
      integrity: authResult.responseIntegrity,
      fingerprint: this.fingerprint,
    });
    this.sendResponse(client, msg, response);
    this.emit('binding', msg, client);
  }
}

export function createStunServer(options?: StunServerOptions): StunServer {
  return new StunServer(options);
}

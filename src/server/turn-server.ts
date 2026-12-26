import { EventEmitter } from 'node:events';
import {
  AddressFamily,
  AttributeType,
  DEFAULT_ALLOCATION_LIFETIME,
  DEFAULT_CHANNEL_LIFETIME,
  DEFAULT_MAX_ALLOCATION_LIFETIME,
  DEFAULT_PERMISSION_LIFETIME,
  DEFAULT_RESERVATION_LIFETIME,
  DEFAULT_SOFTWARE,
  DEFAULT_STUN_PORT,
  DEFAULT_TRANSACTION_CACHE_TTL_MS,
  MessageClass,
  StunErrorCode,
  StunMethod,
  TransportProtocol,
} from '../protocol/constants.js';
import {
  IpFamily,
  TransportAddress,
  codeToFamily,
  ipMatchesCidr,
  isLoopbackIp,
  normalizeIp,
} from '../protocol/address.js';
import { verifyFingerprint } from '../protocol/crypto.js';
import {
  StunMessage,
  buildErrorResponse,
  buildSuccessResponse,
  decodeStunMessage,
  getAttribute,
  getAttributes,
  isStunMessage,
} from '../protocol/message.js';
import { StunAttribute } from '../protocol/attributes.js';
import { decodeChannelData, isChannelData, isValidChannelNumber } from '../protocol/channel-data.js';
import { AuthConfig, Authenticator } from '../auth/authenticator.js';
import {
  BoundAddressInfo,
  ClientContext,
  TlsConfig,
  TransportManager,
} from './transport.js';
import { TransactionCache } from './transaction-cache.js';
import {
  AllocatedRelaySocket,
  InsufficientCapacityError,
  PortAllocator,
} from '../turn/port-allocator.js';
import { Allocation } from '../turn/allocation.js';
import { AllocationManager } from '../turn/allocation-manager.js';

export interface TurnServerOptions {
  /** Bind address for client listeners (default: '0.0.0.0'). */
  host?: string;
  /** Listen port for UDP and TCP (default: 3478). */
  port?: number;
  /** Enable UDP listener (default: true). */
  udp?: boolean;
  /** Enable TCP listener (default: true). */
  tcp?: boolean;
  /** Enable IPv6 UDP listener (default: false). */
  ipv6?: boolean;
  /** IPv6 bind address for client listener when ipv6 is true (default: '::'). */
  ipv6Host?: string;
  /** IPv6 bind port when ipv6 is true (default: same as UDP port). */
  ipv6Port?: number;
  /** Optional TLS configuration (TURNS, default port 5349). */
  tls?: TlsConfig;
  /** Authentication configuration (default: { mode: 'long-term', realm: 'stutter.js' }). */
  auth?: AuthConfig;
  /** Local IP address to bind IPv4 relay sockets on (default: same as host). */
  relayIp?: string;
  /** Local IPv6 address to bind IPv6 relay sockets on (enables IPv6 allocations when set). */
  relayIpv6?: string;
  /** Public IPv4 address advertised in XOR-RELAYED-ADDRESS (useful behind NAT). */
  externalIp?: string;
  /** Public IPv6 address advertised in XOR-RELAYED-ADDRESS. */
  externalIpv6?: string;
  /** Minimum UDP port for relay allocations (default: 49152). */
  minPort?: number;
  /** Maximum UDP port for relay allocations (default: 65535). */
  maxPort?: number;
  /** Default allocation lifetime in seconds (default: 600). */
  defaultLifetime?: number;
  /** Maximum allocation lifetime in seconds (default: 3600). */
  maxLifetime?: number;
  /** Permission lifetime in seconds (default: 300). */
  permissionLifetime?: number;
  /** Channel binding lifetime in seconds (default: 600). */
  channelLifetime?: number;
  /** EVEN-PORT reservation token lifetime in seconds (default: 30). */
  reservationLifetime?: number;
  /** Maximum total active allocations (default: 1000). */
  maxAllocations?: number;
  /** Maximum active allocations per authenticated username (default: 100). */
  maxAllocationsPerUser?: number;
  /** Include SOFTWARE attribute in responses; false omits it (default: 'stutter.js/1.0.0'). */
  software?: string | false;
  /** Include FINGERPRINT attribute in responses (default: false). */
  fingerprint?: boolean;
  /** Also include MAPPED-ADDRESS in STUN Binding responses (default: false). */
  includeMappedAddress?: boolean;
  /** Allow legacy RFC 5766 channel range 0x4000..0x7FFE instead of RFC 8656 0x4000..0x4FFF (default: false). */
  rfc5766ChannelRange?: boolean;
  /**
   * Explicitly allow or deny loopback peer addresses.
   * Defaults to true when relayIp is loopback (e.g. 127.0.0.1 / ::1), false otherwise.
   */
  allowLoopbackPeers?: boolean;
  /** Denied peer IP addresses or CIDR ranges (e.g. ['10.0.0.0/8', '169.254.0.0/16']). */
  deniedPeerCidrs?: string[];
  /** Custom peer IP filter returning false to reject with 403 Forbidden. */
  peerFilter?: (peerIp: string, allocation: Allocation) => boolean;
  /** Redirect incoming requests with 300 Try Alternate to this server address. */
  alternateServer?: TransportAddress;
  /** UDP response cache TTL in milliseconds (default: 40000). */
  transactionCacheTtlMs?: number;
}

/**
 * Full RFC 8656 (and backwards-compatible RFC 5766 / RFC 6156) TURN server
 * supporting UDP, TCP, TLS, IPv4 & IPv6 allocations, Send/Data indications,
 * ChannelBind/ChannelData, EVEN-PORT, RESERVATION-TOKEN, and RFC 8489 auth.
 */
export class TurnServer extends EventEmitter {
  readonly options: TurnServerOptions;
  readonly authenticator: Authenticator;
  private readonly portAllocator: PortAllocator;
  private readonly allocations: AllocationManager;
  private readonly txCache: TransactionCache;
  private readonly transport: TransportManager;

  private readonly defaultLifetime: number;
  private readonly maxLifetime: number;
  private readonly permissionLifetime: number;
  private readonly channelLifetime: number;
  private readonly software: string | undefined;
  private readonly fingerprint: boolean;
  private readonly includeMappedAddress: boolean;
  private readonly rfc5766ChannelRange: boolean;
  private readonly allowLoopbackPeers: boolean;
  private readonly deniedPeerCidrs: string[];
  private readonly peerFilter?: (peerIp: string, allocation: Allocation) => boolean;
  private readonly externalIp?: string;
  private readonly externalIpv6?: string;
  private readonly alternateServer?: TransportAddress;

  constructor(options: TurnServerOptions = {}) {
    super();
    this.options = options;

    this.authenticator = new Authenticator(
      options.auth ?? { mode: 'long-term', realm: 'stutter.js' },
    );

    const host = options.host ?? '0.0.0.0';
    const relayIp = options.relayIp ?? (host.includes(':') ? '0.0.0.0' : host);
    const relayIpv6 =
      options.relayIpv6 ?? (options.ipv6 ? options.ipv6Host ?? '::' : host.includes(':') ? host : undefined);

    this.portAllocator = new PortAllocator({
      relayIp,
      relayIpv6,
      minPort: options.minPort,
      maxPort: options.maxPort,
      reservationLifetimeSeconds: options.reservationLifetime ?? DEFAULT_RESERVATION_LIFETIME,
    });

    this.allocations = new AllocationManager({
      maxAllocations: options.maxAllocations,
      maxAllocationsPerUser: options.maxAllocationsPerUser,
    });

    this.txCache = new TransactionCache({
      ttlMs: options.transactionCacheTtlMs ?? DEFAULT_TRANSACTION_CACHE_TTL_MS,
    });

    this.defaultLifetime = options.defaultLifetime ?? DEFAULT_ALLOCATION_LIFETIME;
    this.maxLifetime = options.maxLifetime ?? DEFAULT_MAX_ALLOCATION_LIFETIME;
    this.permissionLifetime = options.permissionLifetime ?? DEFAULT_PERMISSION_LIFETIME;
    this.channelLifetime = options.channelLifetime ?? DEFAULT_CHANNEL_LIFETIME;
    this.software =
      options.software === false
        ? undefined
        : options.software !== undefined
          ? options.software || undefined
          : DEFAULT_SOFTWARE;
    this.fingerprint = options.fingerprint ?? false;
    this.includeMappedAddress = options.includeMappedAddress ?? false;
    this.rfc5766ChannelRange = options.rfc5766ChannelRange ?? false;
    this.deniedPeerCidrs = options.deniedPeerCidrs ? [...options.deniedPeerCidrs] : [];
    this.peerFilter = options.peerFilter;
    this.externalIp = options.externalIp ? normalizeIp(options.externalIp).address : undefined;
    this.externalIpv6 = options.externalIpv6
      ? normalizeIp(options.externalIpv6).address
      : undefined;
    this.alternateServer = options.alternateServer;

    if (options.allowLoopbackPeers !== undefined) {
      this.allowLoopbackPeers = options.allowLoopbackPeers;
    } else {
      const normalizedRelay = normalizeIp(relayIp);
      this.allowLoopbackPeers = isLoopbackIp(normalizedRelay.address);
    }

    this.transport = new TransportManager({
      host,
      port: options.port ?? DEFAULT_STUN_PORT,
      udp: options.udp ?? true,
      tcp: options.tcp ?? true,
      ipv6: options.ipv6 ?? false,
      ipv6Host: options.ipv6Host,
      ipv6Port: options.ipv6Port,
      tls: options.tls,
      allowChannelData: true,
      onPacket: (data, kind, client) => {
        if (kind === 'channel') {
          this.handleChannelData(data, client);
        } else if (kind === 'stun') {
          void this.handleStunPacket(data, client);
        } else if (isChannelData(data)) {
          this.handleChannelData(data, client);
        } else if (isStunMessage(data)) {
          void this.handleStunPacket(data, client);
        }
      },
      onClientDisconnect: (fiveTupleKey) => {
        // RFC 8656 §7.1: Allocations over TCP/TLS are deleted when the connection closes
        const removed = this.allocations.delete(fiveTupleKey);
        if (removed) {
          this.emit('allocationDeleted', fiveTupleKey, 'disconnect');
        }
      },
      onError: (err) => {
        this.emit('error', err);
      },
    });
  }

  get addresses(): BoundAddressInfo {
    return this.transport.addresses;
  }

  get allocationCount(): number {
    return this.allocations.size;
  }

  async listen(): Promise<BoundAddressInfo> {
    const info = await this.transport.listen();
    this.emit('listening', info);
    return info;
  }

  async close(): Promise<void> {
    this.txCache.close();
    this.portAllocator.closeAllReservations();
    this.allocations.closeAll();
    await this.transport.close();
    this.emit('close');
  }

  private baseAttributes(): StunAttribute[] {
    return this.software ? [{ type: AttributeType.SOFTWARE, value: this.software }] : [];
  }

  private sendResponse(client: ClientContext, msg: StunMessage, response: Buffer): void {
    if (client.transport === 'udp') {
      this.txCache.set(client.fiveTupleKey, msg.transactionId, response);
    }
    client.send(response);
  }

  private isPeerAllowed(peerIp: string, allocation?: Allocation): boolean {
    let norm: { address: string; family: IpFamily };
    try {
      norm = normalizeIp(peerIp);
    } catch {
      return false;
    }

    if (!this.allowLoopbackPeers && isLoopbackIp(norm.address)) {
      return false;
    }

    for (const cidr of this.deniedPeerCidrs) {
      if (ipMatchesCidr(norm.address, cidr)) {
        return false;
      }
    }

    if (this.peerFilter && allocation && !this.peerFilter(norm.address, allocation)) {
      return false;
    }

    return true;
  }

  private advertisedRelayAddress(family: IpFamily, port: number): TransportAddress {
    if (family === 'IPv6') {
      if (this.externalIpv6) {
        return { address: this.externalIpv6, port, family: 'IPv6' };
      }
      const raw = this.portAllocator.defaultRelayIpv6 ?? '::1';
      const norm = normalizeIp(raw);
      return {
        address: norm.address === '::' ? '::1' : norm.address,
        port,
        family: 'IPv6',
      };
    }

    if (this.externalIp) {
      return { address: this.externalIp, port, family: 'IPv4' };
    }
    const norm = normalizeIp(this.portAllocator.defaultRelayIp);
    return {
      address: norm.address === '0.0.0.0' ? '127.0.0.1' : norm.address,
      port,
      family: 'IPv4',
    };
  }

  /**
   * Computes desired lifetime per RFC 8656 §7.2.
   */
  private computeDesiredLifetime(requestedLifetime: number | undefined, isRefresh: boolean): number {
    if (requestedLifetime === undefined) {
      return this.defaultLifetime;
    }
    if (isRefresh && requestedLifetime === 0) {
      return 0;
    }
    const capped = Math.min(requestedLifetime, this.maxLifetime);
    return Math.max(this.defaultLifetime, capped);
  }

  private handleChannelData(data: Buffer, client: ClientContext): void {
    let channelMsg;
    try {
      channelMsg = decodeChannelData(data, client.transport !== 'udp');
    } catch {
      return;
    }

    const allocation = this.allocations.get(client.fiveTupleKey);
    if (!allocation) {
      return;
    }
    const peer = allocation.getPeerForChannel(channelMsg.channelNumber);
    if (!peer) {
      return;
    }
    allocation.sendToPeer(peer, channelMsg.data);
  }

  private async handleStunPacket(data: Buffer, client: ClientContext): Promise<void> {
    let msg: StunMessage;
    try {
      msg = decodeStunMessage(data);
    } catch {
      return;
    }

    // Validate FINGERPRINT if present; silently discard on mismatch
    if (msg.fingerprintOffset !== undefined) {
      if (!verifyFingerprint(msg.raw, msg.fingerprintOffset)) {
        return;
      }
    }

    // Silently ignore responses/error responses
    if (
      msg.messageClass === MessageClass.SUCCESS_RESPONSE ||
      msg.messageClass === MessageClass.ERROR_RESPONSE
    ) {
      return;
    }

    if (msg.messageClass === MessageClass.INDICATION) {
      if (msg.method === StunMethod.SEND) {
        this.handleSendIndication(msg, client);
      } else if (msg.method === StunMethod.BINDING) {
        this.emit('indication', msg, client);
      }
      return;
    }

    // Check UDP transaction cache first
    if (client.transport === 'udp') {
      const cached = this.txCache.get(client.fiveTupleKey, msg.transactionId);
      if (cached) {
        client.send(cached);
        return;
      }
    }

    switch (msg.method) {
      case StunMethod.BINDING:
        this.handleBindingRequest(msg, client);
        break;
      case StunMethod.ALLOCATE:
        await this.handleAllocateRequest(msg, client);
        break;
      case StunMethod.REFRESH:
        await this.handleRefreshRequest(msg, client);
        break;
      case StunMethod.CREATE_PERMISSION:
        await this.handleCreatePermissionRequest(msg, client);
        break;
      case StunMethod.CHANNEL_BIND:
        await this.handleChannelBindRequest(msg, client);
        break;
      default: {
        const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
          extraAttributes: this.baseAttributes(),
          fingerprint: this.fingerprint,
        });
        this.sendResponse(client, msg, errResp);
      }
    }
  }

  private handleBindingRequest(msg: StunMessage, client: ClientContext): void {
    // STUN Binding is allowed unauthenticated on a TURN server (RFC 8656 §6)
    if (msg.unknownRequiredAttributes.length > 0) {
      const errResp = buildErrorResponse(msg, StunErrorCode.UNKNOWN_ATTRIBUTE, {
        extraAttributes: [
          { type: AttributeType.UNKNOWN_ATTRIBUTES, value: msg.unknownRequiredAttributes },
          ...this.baseAttributes(),
        ],
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    const attrs: StunAttribute[] = [
      { type: AttributeType.XOR_MAPPED_ADDRESS, value: client.remote },
    ];
    if (this.includeMappedAddress) {
      attrs.push({ type: AttributeType.MAPPED_ADDRESS, value: client.remote });
    }
    attrs.push(...this.baseAttributes());

    const response = buildSuccessResponse(msg, attrs, { fingerprint: this.fingerprint });
    this.sendResponse(client, msg, response);
    this.emit('binding', msg, client);
  }

  private handleSendIndication(msg: StunMessage, client: ClientContext): void {
    // RFC 8656 §11.1: silently ignore if unknown comprehension-required attributes exist
    if (msg.unknownRequiredAttributes.length > 0) {
      return;
    }
    const allocation = this.allocations.get(client.fiveTupleKey);
    if (!allocation) {
      return;
    }
    const peerAttr = getAttribute(msg, AttributeType.XOR_PEER_ADDRESS);
    const dataAttr = getAttribute(msg, AttributeType.DATA);
    if (!peerAttr || !dataAttr) {
      return;
    }
    if (peerAttr.value.family !== allocation.relayFamily) {
      return;
    }
    if (!allocation.hasPermission(peerAttr.value.address)) {
      return;
    }
    allocation.sendToPeer(peerAttr.value, dataAttr.value);
  }

  private async handleAllocateRequest(msg: StunMessage, client: ClientContext): Promise<void> {
    // 1. Authenticate
    const authResult = await this.authenticator.authenticate(msg, client.remote.address);
    if (!authResult.ok) {
      const errResp = buildErrorResponse(msg, authResult.code, {
        extraAttributes: [...authResult.challengeAttributes, ...this.baseAttributes()],
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // Optional 300 Try Alternate redirect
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

    // 2. Check existing allocation for this 5-tuple (retransmission vs 437 mismatch)
    const existing = this.allocations.get(client.fiveTupleKey);
    if (existing) {
      if (existing.allocateTxId.equals(msg.transactionId)) {
        client.send(existing.allocateResponse);
        return;
      }
      const errResp = buildErrorResponse(msg, StunErrorCode.ALLOCATION_MISMATCH, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // 3. Check unknown comprehension-required attributes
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

    // 4. DONT-FRAGMENT is not supported -> 420 Unknown Attribute (RFC 8656 §7.2)
    if (getAttribute(msg, AttributeType.DONT_FRAGMENT)) {
      const errResp = buildErrorResponse(msg, StunErrorCode.UNKNOWN_ATTRIBUTE, {
        extraAttributes: [
          { type: AttributeType.UNKNOWN_ATTRIBUTES, value: [AttributeType.DONT_FRAGMENT] },
          ...this.baseAttributes(),
        ],
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // 5. REQUESTED-TRANSPORT is mandatory and must be UDP (17)
    const transportAttr = getAttribute(msg, AttributeType.REQUESTED_TRANSPORT);
    if (!transportAttr) {
      const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
        reason: 'Missing REQUESTED-TRANSPORT attribute',
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }
    if (transportAttr.value !== TransportProtocol.UDP) {
      const errResp = buildErrorResponse(msg, StunErrorCode.UNSUPPORTED_TRANSPORT_PROTOCOL, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // 6. Validate EVEN-PORT, RESERVATION-TOKEN, and REQUESTED-ADDRESS-FAMILY combinations
    const evenPortAttr = getAttribute(msg, AttributeType.EVEN_PORT);
    const reservationTokenAttr = getAttribute(msg, AttributeType.RESERVATION_TOKEN);
    const reqFamilyAttr = getAttribute(msg, AttributeType.REQUESTED_ADDRESS_FAMILY);

    if (evenPortAttr && reservationTokenAttr) {
      const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
        reason: 'EVEN-PORT and RESERVATION-TOKEN are mutually exclusive',
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    if (reservationTokenAttr && reqFamilyAttr) {
      const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
        reason: 'RESERVATION-TOKEN and REQUESTED-ADDRESS-FAMILY are mutually exclusive',
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    let targetFamily: IpFamily = 'IPv4';
    if (reqFamilyAttr) {
      if (reqFamilyAttr.value === AddressFamily.IPv4) {
        targetFamily = 'IPv4';
      } else if (reqFamilyAttr.value === AddressFamily.IPv6) {
        if (!this.portAllocator.defaultRelayIpv6) {
          const errResp = buildErrorResponse(msg, StunErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED, {
            extraAttributes: this.baseAttributes(),
            integrity: authResult.responseIntegrity,
            fingerprint: this.fingerprint,
          });
          this.sendResponse(client, msg, errResp);
          return;
        }
        targetFamily = 'IPv6';
      } else {
        const errResp = buildErrorResponse(msg, StunErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED, {
          extraAttributes: this.baseAttributes(),
          integrity: authResult.responseIntegrity,
          fingerprint: this.fingerprint,
        });
        this.sendResponse(client, msg, errResp);
        return;
      }
    }

    // 7. Quota check
    if (!this.allocations.canAllocate(authResult.username)) {
      const errResp = buildErrorResponse(msg, StunErrorCode.ALLOCATION_QUOTA_REACHED, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // 8. Compute lifetime
    const lifetimeAttr = getAttribute(msg, AttributeType.LIFETIME);
    const lifetime = this.computeDesiredLifetime(lifetimeAttr?.value, false);

    // 9. Allocate real OS relay socket
    let allocated: AllocatedRelaySocket;
    try {
      if (reservationTokenAttr) {
        allocated = this.portAllocator.redeemReservation(reservationTokenAttr.value);
      } else if (evenPortAttr) {
        allocated = await this.portAllocator.allocateEvenPort(
          targetFamily,
          evenPortAttr.value.reserveNext,
        );
      } else {
        allocated = await this.portAllocator.allocate(targetFamily);
      }
    } catch (err) {
      if (err instanceof InsufficientCapacityError) {
        const errResp = buildErrorResponse(msg, StunErrorCode.INSUFFICIENT_CAPACITY, {
          extraAttributes: this.baseAttributes(),
          integrity: authResult.responseIntegrity,
          fingerprint: this.fingerprint,
        });
        this.sendResponse(client, msg, errResp);
        return;
      }
      throw err;
    }

    const relayedAddress = this.advertisedRelayAddress(allocated.family, allocated.port);

    // 10. Build Allocate Success Response
    const attrs: StunAttribute[] = [
      { type: AttributeType.XOR_RELAYED_ADDRESS, value: relayedAddress },
      { type: AttributeType.LIFETIME, value: lifetime },
      { type: AttributeType.XOR_MAPPED_ADDRESS, value: client.remote },
    ];
    if (allocated.reservationToken) {
      attrs.push({ type: AttributeType.RESERVATION_TOKEN, value: allocated.reservationToken });
    }
    attrs.push(...this.baseAttributes());

    const response = buildSuccessResponse(msg, attrs, {
      integrity: authResult.responseIntegrity,
      fingerprint: this.fingerprint,
    });

    const allocation = new Allocation({
      client,
      username: authResult.username,
      relaySocket: allocated.socket,
      relayFamily: allocated.family,
      relayedAddress,
      lifetimeSeconds: lifetime,
      allocateTxId: msg.transactionId,
      allocateResponse: response,
      permissionLifetimeSeconds: this.permissionLifetime,
      channelLifetimeSeconds: this.channelLifetime,
      onExpire: (alloc) => {
        if (this.allocations.get(alloc.fiveTupleKey) === alloc) {
          this.allocations.delete(alloc.fiveTupleKey);
          this.emit('allocationDeleted', alloc.fiveTupleKey, 'expired');
        }
      },
      onError: (err) => this.emit('error', err),
    });

    this.allocations.add(allocation);
    this.sendResponse(client, msg, response);
    this.emit('allocation', allocation);
  }

  private async handleRefreshRequest(msg: StunMessage, client: ClientContext): Promise<void> {
    const authResult = await this.authenticator.authenticate(msg, client.remote.address);
    if (!authResult.ok) {
      const errResp = buildErrorResponse(msg, authResult.code, {
        extraAttributes: [...authResult.challengeAttributes, ...this.baseAttributes()],
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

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

    const allocation = this.allocations.get(client.fiveTupleKey);
    if (!allocation) {
      const errResp = buildErrorResponse(msg, StunErrorCode.ALLOCATION_MISMATCH, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    if (allocation.username !== authResult.username) {
      const errResp = buildErrorResponse(msg, StunErrorCode.WRONG_CREDENTIALS, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    const reqFamilyAttr = getAttribute(msg, AttributeType.REQUESTED_ADDRESS_FAMILY);
    if (reqFamilyAttr) {
      let requestedFamily: IpFamily | undefined;
      try {
        requestedFamily = codeToFamily(reqFamilyAttr.value);
      } catch {
        requestedFamily = undefined;
      }
      if (!requestedFamily || requestedFamily !== allocation.relayFamily) {
        const errResp = buildErrorResponse(msg, StunErrorCode.PEER_ADDRESS_FAMILY_MISMATCH, {
          extraAttributes: this.baseAttributes(),
          integrity: authResult.responseIntegrity,
          fingerprint: this.fingerprint,
        });
        this.sendResponse(client, msg, errResp);
        return;
      }
    }

    const lifetimeAttr = getAttribute(msg, AttributeType.LIFETIME);
    const lifetime = this.computeDesiredLifetime(lifetimeAttr?.value, true);

    if (lifetime === 0) {
      this.allocations.delete(client.fiveTupleKey);
      this.emit('allocationDeleted', client.fiveTupleKey, 'refresh');
    } else {
      allocation.setLifetime(lifetime);
    }

    const response = buildSuccessResponse(
      msg,
      [{ type: AttributeType.LIFETIME, value: lifetime }, ...this.baseAttributes()],
      {
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      },
    );
    this.sendResponse(client, msg, response);
  }

  private async handleCreatePermissionRequest(
    msg: StunMessage,
    client: ClientContext,
  ): Promise<void> {
    const authResult = await this.authenticator.authenticate(msg, client.remote.address);
    if (!authResult.ok) {
      const errResp = buildErrorResponse(msg, authResult.code, {
        extraAttributes: [...authResult.challengeAttributes, ...this.baseAttributes()],
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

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

    const allocation = this.allocations.get(client.fiveTupleKey);
    if (!allocation) {
      const errResp = buildErrorResponse(msg, StunErrorCode.ALLOCATION_MISMATCH, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    if (allocation.username !== authResult.username) {
      const errResp = buildErrorResponse(msg, StunErrorCode.WRONG_CREDENTIALS, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    const peerAttrs = getAttributes(msg, AttributeType.XOR_PEER_ADDRESS);
    if (peerAttrs.length === 0) {
      const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
        reason: 'Missing XOR-PEER-ADDRESS attribute',
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    // Atomic validation of all XOR-PEER-ADDRESS attributes (RFC 8656 §10.2)
    for (const peerAttr of peerAttrs) {
      if (peerAttr.value.family !== allocation.relayFamily) {
        const errResp = buildErrorResponse(msg, StunErrorCode.PEER_ADDRESS_FAMILY_MISMATCH, {
          extraAttributes: this.baseAttributes(),
          integrity: authResult.responseIntegrity,
          fingerprint: this.fingerprint,
        });
        this.sendResponse(client, msg, errResp);
        return;
      }
      if (!this.isPeerAllowed(peerAttr.value.address, allocation)) {
        const errResp = buildErrorResponse(msg, StunErrorCode.FORBIDDEN, {
          extraAttributes: this.baseAttributes(),
          integrity: authResult.responseIntegrity,
          fingerprint: this.fingerprint,
        });
        this.sendResponse(client, msg, errResp);
        return;
      }
    }

    const now = Date.now();
    for (const peerAttr of peerAttrs) {
      allocation.installPermission(peerAttr.value.address, now);
    }

    const response = buildSuccessResponse(msg, this.baseAttributes(), {
      integrity: authResult.responseIntegrity,
      fingerprint: this.fingerprint,
    });
    this.sendResponse(client, msg, response);
  }

  private async handleChannelBindRequest(msg: StunMessage, client: ClientContext): Promise<void> {
    const authResult = await this.authenticator.authenticate(msg, client.remote.address);
    if (!authResult.ok) {
      const errResp = buildErrorResponse(msg, authResult.code, {
        extraAttributes: [...authResult.challengeAttributes, ...this.baseAttributes()],
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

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

    const allocation = this.allocations.get(client.fiveTupleKey);
    if (!allocation) {
      const errResp = buildErrorResponse(msg, StunErrorCode.ALLOCATION_MISMATCH, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    if (allocation.username !== authResult.username) {
      const errResp = buildErrorResponse(msg, StunErrorCode.WRONG_CREDENTIALS, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    const channelAttr = getAttribute(msg, AttributeType.CHANNEL_NUMBER);
    const peerAttr = getAttribute(msg, AttributeType.XOR_PEER_ADDRESS);
    if (!channelAttr || !peerAttr) {
      const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
        reason: 'Missing CHANNEL-NUMBER or XOR-PEER-ADDRESS attribute',
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    if (!isValidChannelNumber(channelAttr.value, this.rfc5766ChannelRange)) {
      const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
        reason: 'Channel number out of allowed range',
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    if (peerAttr.value.family !== allocation.relayFamily) {
      const errResp = buildErrorResponse(msg, StunErrorCode.PEER_ADDRESS_FAMILY_MISMATCH, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    if (!this.isPeerAllowed(peerAttr.value.address, allocation)) {
      const errResp = buildErrorResponse(msg, StunErrorCode.FORBIDDEN, {
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    if (!allocation.canBindChannel(channelAttr.value, peerAttr.value)) {
      const errResp = buildErrorResponse(msg, StunErrorCode.BAD_REQUEST, {
        reason: 'Channel number or peer address already bound',
        extraAttributes: this.baseAttributes(),
        integrity: authResult.responseIntegrity,
        fingerprint: this.fingerprint,
      });
      this.sendResponse(client, msg, errResp);
      return;
    }

    allocation.bindChannel(channelAttr.value, peerAttr.value);

    const response = buildSuccessResponse(msg, this.baseAttributes(), {
      integrity: authResult.responseIntegrity,
      fingerprint: this.fingerprint,
    });
    this.sendResponse(client, msg, response);
  }
}

export function createTurnServer(options?: TurnServerOptions): TurnServer {
  return new TurnServer(options);
}

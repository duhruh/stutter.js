import dgram from 'node:dgram';
import {
  AttributeType,
  DEFAULT_CHANNEL_LIFETIME,
  DEFAULT_PERMISSION_LIFETIME,
  MessageClass,
  StunMethod,
} from '../protocol/constants.js';
import { IpFamily, TransportAddress, normalizeIp } from '../protocol/address.js';
import { encodeStunMessage } from '../protocol/message.js';
import { encodeChannelData } from '../protocol/channel-data.js';
import { ClientContext } from '../server/transport.js';

export interface AllocationOptions {
  client: ClientContext;
  username?: string;
  relaySocket: dgram.Socket;
  relayFamily: IpFamily;
  relayedAddress: TransportAddress;
  lifetimeSeconds: number;
  allocateTxId: Buffer;
  allocateResponse: Buffer;
  permissionLifetimeSeconds?: number;
  channelLifetimeSeconds?: number;
  onExpire: (allocation: Allocation) => void;
  onError?: (err: Error) => void;
}

interface ChannelBinding {
  channelNumber: number;
  peer: TransportAddress;
  peerKey: string;
  expiresAt: number;
}

function makePeerKey(addr: TransportAddress): string {
  return `${addr.address}:${addr.port}`;
}

/**
 * Represents a single active TURN allocation (RFC 8656 §5):
 * owns the relayed UDP socket, expiration timer, IP-based permissions,
 * and bidirectional channel bindings.
 */
export class Allocation {
  readonly fiveTupleKey: string;
  readonly client: ClientContext;
  readonly username?: string;
  readonly relaySocket: dgram.Socket;
  readonly relayFamily: IpFamily;
  readonly relayedAddress: TransportAddress;
  readonly allocateTxId: Buffer;
  readonly allocateResponse: Buffer;

  private readonly permissionLifetimeMs: number;
  private readonly channelLifetimeMs: number;
  private readonly onExpire: (allocation: Allocation) => void;
  private readonly onError?: (err: Error) => void;

  /** Map of normalized peer IP -> expiry epoch ms (RFC 8656 §9: permissions are IP-only). */
  private readonly permissions = new Map<string, number>();
  /** Map of channelNumber -> binding. */
  private readonly channelsByNumber = new Map<number, ChannelBinding>();
  /** Map of `${peerIp}:${peerPort}` -> channelNumber. */
  private readonly channelsByPeer = new Map<string, number>();

  private lifetimeTimer?: NodeJS.Timeout;
  private closed = false;
  expiresAt = 0;

  constructor(options: AllocationOptions) {
    this.client = options.client;
    this.fiveTupleKey = options.client.fiveTupleKey;
    this.username = options.username;
    this.relaySocket = options.relaySocket;
    this.relayFamily = options.relayFamily;
    this.relayedAddress = options.relayedAddress;
    this.allocateTxId = Buffer.from(options.allocateTxId);
    this.allocateResponse = Buffer.from(options.allocateResponse);
    this.permissionLifetimeMs =
      (options.permissionLifetimeSeconds ?? DEFAULT_PERMISSION_LIFETIME) * 1000;
    this.channelLifetimeMs = (options.channelLifetimeSeconds ?? DEFAULT_CHANNEL_LIFETIME) * 1000;
    this.onExpire = options.onExpire;
    this.onError = options.onError;

    this.relaySocket.on('error', (err) => {
      if (!this.closed) {
        this.onError?.(err);
      }
    });

    this.relaySocket.on('message', (data, rinfo) => {
      this.handlePeerPacket(data, rinfo);
    });

    this.setLifetime(options.lifetimeSeconds);
  }

  get isClosed(): boolean {
    return this.closed;
  }

  setLifetime(seconds: number): void {
    if (this.closed) return;
    if (this.lifetimeTimer) {
      clearTimeout(this.lifetimeTimer);
      this.lifetimeTimer = undefined;
    }
    this.expiresAt = Date.now() + seconds * 1000;
    this.lifetimeTimer = setTimeout(() => {
      this.onExpire(this);
    }, seconds * 1000);
    this.lifetimeTimer.unref();
  }

  installPermission(peerIp: string, now = Date.now()): void {
    const norm = normalizeIp(peerIp);
    this.permissions.set(norm.address, now + this.permissionLifetimeMs);
  }

  hasPermission(peerIp: string, now = Date.now()): boolean {
    const norm = normalizeIp(peerIp);
    const expiresAt = this.permissions.get(norm.address);
    if (expiresAt === undefined) {
      return false;
    }
    if (now >= expiresAt) {
      this.permissions.delete(norm.address);
      return false;
    }
    return true;
  }

  getChannelForPeer(peer: TransportAddress, now = Date.now()): number | undefined {
    const peerKey = makePeerKey(peer);
    const ch = this.channelsByPeer.get(peerKey);
    if (ch === undefined) return undefined;
    const binding = this.channelsByNumber.get(ch);
    if (!binding || now >= binding.expiresAt) {
      this.removeChannel(ch);
      return undefined;
    }
    return ch;
  }

  getPeerForChannel(channelNumber: number, now = Date.now()): TransportAddress | undefined {
    const binding = this.channelsByNumber.get(channelNumber);
    if (!binding) return undefined;
    if (now >= binding.expiresAt) {
      this.removeChannel(channelNumber);
      return undefined;
    }
    return binding.peer;
  }

  /**
   * Validates bijection rules for ChannelBind (RFC 8656 §12.2):
   * A channel number cannot be rebound to a different peer address, and a peer
   * address cannot be bound to a different channel number while active.
   */
  canBindChannel(channelNumber: number, peer: TransportAddress, now = Date.now()): boolean {
    const peerKey = makePeerKey(peer);

    const existingByChannel = this.channelsByNumber.get(channelNumber);
    if (existingByChannel) {
      if (now >= existingByChannel.expiresAt) {
        this.removeChannel(channelNumber);
      } else if (existingByChannel.peerKey !== peerKey) {
        return false;
      }
    }

    const existingChannelNum = this.channelsByPeer.get(peerKey);
    if (existingChannelNum !== undefined) {
      const binding = this.channelsByNumber.get(existingChannelNum);
      if (!binding || now >= binding.expiresAt) {
        this.removeChannel(existingChannelNum);
      } else if (existingChannelNum !== channelNumber) {
        return false;
      }
    }

    return true;
  }

  bindChannel(channelNumber: number, peer: TransportAddress, now = Date.now()): void {
    const peerKey = makePeerKey(peer);
    const binding: ChannelBinding = {
      channelNumber,
      peer: { ...peer },
      peerKey,
      expiresAt: now + this.channelLifetimeMs,
    };
    this.channelsByNumber.set(channelNumber, binding);
    this.channelsByPeer.set(peerKey, channelNumber);
    // RFC 8656 §12.2: ChannelBind also installs/refreshes permission for the peer IP
    this.installPermission(peer.address, now);
  }

  private removeChannel(channelNumber: number): void {
    const binding = this.channelsByNumber.get(channelNumber);
    if (binding) {
      this.channelsByNumber.delete(channelNumber);
      if (this.channelsByPeer.get(binding.peerKey) === channelNumber) {
        this.channelsByPeer.delete(binding.peerKey);
      }
    }
  }

  sendToPeer(peer: TransportAddress, data: Buffer): void {
    if (this.closed) return;
    this.relaySocket.send(data, peer.port, peer.address, (err) => {
      if (err && !this.closed) {
        this.onError?.(err);
      }
    });
  }

  private handlePeerPacket(data: Buffer, rinfo: dgram.RemoteInfo): void {
    if (this.closed) return;
    let norm: { address: string; family: IpFamily };
    try {
      norm = normalizeIp(rinfo.address);
    } catch {
      return;
    }
    const peer: TransportAddress = {
      address: norm.address,
      port: rinfo.port,
      family: norm.family,
    };

    const now = Date.now();
    // RFC 8656 §11.3: silently discard packets from peers without an active permission
    if (!this.hasPermission(peer.address, now)) {
      return;
    }

    // Prefer ChannelData if an active channel is bound to this exact peer transport address
    const channelNumber = this.getChannelForPeer(peer, now);
    if (channelNumber !== undefined) {
      const padTo4 = this.client.transport !== 'udp';
      this.client.send(encodeChannelData(channelNumber, data, padTo4));
      return;
    }

    // Otherwise wrap in a TURN Data Indication
    const indication = encodeStunMessage({
      method: StunMethod.DATA,
      messageClass: MessageClass.INDICATION,
      attributes: [
        { type: AttributeType.XOR_PEER_ADDRESS, value: peer },
        { type: AttributeType.DATA, value: data },
      ],
    });
    this.client.send(indication);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.lifetimeTimer) {
      clearTimeout(this.lifetimeTimer);
      this.lifetimeTimer = undefined;
    }
    this.permissions.clear();
    this.channelsByNumber.clear();
    this.channelsByPeer.clear();
    try {
      this.relaySocket.close();
    } catch {
      // ignore
    }
  }
}

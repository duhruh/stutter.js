import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';
import { TransportAddress, normalizeIp } from '../protocol/address.js';
import { FramingError, StreamFramer } from '../protocol/framer.js';

export type TransportProtocolName = 'udp' | 'tcp' | 'tls';

export interface ClientContext {
  transport: TransportProtocolName;
  remote: TransportAddress;
  local: TransportAddress;
  /** Unique 5-tuple key identifying this client transport connection. */
  fiveTupleKey: string;
  send(data: Buffer): void;
}

export interface BoundAddressInfo {
  udp?: TransportAddress;
  udp6?: TransportAddress;
  tcp?: TransportAddress;
  tls?: TransportAddress;
}

export interface TlsConfig {
  cert: string | Buffer;
  key: string | Buffer;
  ca?: string | Buffer | Array<string | Buffer>;
  passphrase?: string;
  port?: number;
  host?: string;
}

export interface TransportManagerOptions {
  host?: string;
  port?: number;
  udp?: boolean;
  tcp?: boolean;
  ipv6?: boolean;
  ipv6Host?: string;
  ipv6Port?: number;
  tls?: TlsConfig;
  allowChannelData?: boolean;
  onPacket: (data: Buffer, kind: 'udp' | 'stun' | 'channel', client: ClientContext) => void;
  onClientDisconnect?: (fiveTupleKey: string) => void;
  onError?: (err: Error) => void;
}

export function makeFiveTupleKey(
  transport: TransportProtocolName,
  remote: TransportAddress,
  local: TransportAddress,
): string {
  const proto = transport === 'udp' ? 'udp' : transport;
  return `${proto}|${remote.address}:${remote.port}|${local.address}:${local.port}`;
}

function toTransportAddress(address: string, port: number): TransportAddress {
  const norm = normalizeIp(address);
  return { address: norm.address, port, family: norm.family };
}

/**
 * Manages UDP (IPv4 + optional IPv6), TCP, and TLS listeners for STUN and TURN servers,
 * normalizing IPv4-mapped IPv6 addresses, handling stream framing, and tracking all
 * active sockets for clean shutdown.
 */
export class TransportManager {
  private readonly options: TransportManagerOptions;
  private udpSocket?: dgram.Socket;
  private udp6Socket?: dgram.Socket;
  private tcpServer?: net.Server;
  private tlsServer?: tls.Server;
  private readonly activeSockets = new Set<net.Socket>();
  private readonly bound: BoundAddressInfo = {};
  private listening = false;

  constructor(options: TransportManagerOptions) {
    this.options = options;
  }

  get addresses(): BoundAddressInfo {
    return { ...this.bound };
  }

  async listen(): Promise<BoundAddressInfo> {
    if (this.listening) {
      return this.addresses;
    }

    const host = this.options.host ?? '0.0.0.0';
    const port = this.options.port ?? 3478;
    const enableUdp = this.options.udp ?? true;
    const enableTcp = this.options.tcp ?? true;
    const enableIpv6 = this.options.ipv6 ?? false;

    try {
      if (enableUdp) {
        const isV6Host = host.includes(':');
        const socket = await this.bindUdp(isV6Host ? 'udp6' : 'udp4', host, port);
        this.udpSocket = socket;
        const addr = socket.address();
        this.bound.udp = toTransportAddress(addr.address, addr.port);
      }

      if (enableIpv6 && !host.includes(':')) {
        const v6Host = this.options.ipv6Host ?? '::';
        const v6Port = this.options.ipv6Port ?? this.bound.udp?.port ?? port;
        const socket6 = await this.bindUdp('udp6', v6Host, v6Port, true);
        this.udp6Socket = socket6;
        const addr6 = socket6.address();
        this.bound.udp6 = toTransportAddress(addr6.address, addr6.port);
      }

      if (enableTcp) {
        const tcpPort = this.bound.udp?.port ?? port;
        const server = await this.bindTcp(host, tcpPort);
        this.tcpServer = server;
        const addr = server.address() as net.AddressInfo;
        this.bound.tcp = toTransportAddress(addr.address, addr.port);
      }

      if (this.options.tls) {
        const tlsHost = this.options.tls.host ?? host;
        const tlsPort = this.options.tls.port ?? 5349;
        const server = await this.bindTls(this.options.tls, tlsHost, tlsPort);
        this.tlsServer = server;
        const addr = server.address() as net.AddressInfo;
        this.bound.tls = toTransportAddress(addr.address, addr.port);
      }

      this.listening = true;
      return this.addresses;
    } catch (err) {
      await this.close();
      throw err;
    }
  }

  private bindUdp(
    type: 'udp4' | 'udp6',
    host: string,
    port: number,
    ipv6Only = false,
  ): Promise<dgram.Socket> {
    return new Promise((resolve, reject) => {
      const socket = dgram.createSocket({ type, ipv6Only });
      const onError = (err: Error) => {
        socket.removeListener('listening', onListening);
        try {
          socket.close();
        } catch {
          // ignore
        }
        reject(err);
      };
      const onListening = () => {
        socket.removeListener('error', onError);
        socket.on('error', (err) => this.options.onError?.(err));
        socket.on('message', (msg, rinfo) => {
          const localRaw = socket.address();
          const remote = toTransportAddress(rinfo.address, rinfo.port);
          const local = toTransportAddress(localRaw.address, localRaw.port);
          const fiveTupleKey = makeFiveTupleKey('udp', remote, local);
          const ctx: ClientContext = {
            transport: 'udp',
            remote,
            local,
            fiveTupleKey,
            send: (data: Buffer) => {
              socket.send(data, remote.port, remote.address, (err) => {
                if (err) this.options.onError?.(err);
              });
            },
          };
          this.options.onPacket(msg, 'udp', ctx);
        });
        resolve(socket);
      };
      socket.once('error', onError);
      socket.once('listening', onListening);
      socket.bind(port, host);
    });
  }

  private attachStreamSocket(socket: net.Socket, transport: 'tcp' | 'tls'): void {
    this.activeSockets.add(socket);

    const remoteAddr = socket.remoteAddress;
    const remotePort = socket.remotePort;
    const localAddr = socket.localAddress;
    const localPort = socket.localPort;

    if (!remoteAddr || remotePort === undefined || !localAddr || localPort === undefined) {
      socket.destroy();
      this.activeSockets.delete(socket);
      return;
    }

    const remote = toTransportAddress(remoteAddr, remotePort);
    const local = toTransportAddress(localAddr, localPort);
    const fiveTupleKey = makeFiveTupleKey(transport, remote, local);

    const framer = new StreamFramer({
      allowChannelData: this.options.allowChannelData ?? true,
    });

    const ctx: ClientContext = {
      transport,
      remote,
      local,
      fiveTupleKey,
      send: (data: Buffer) => {
        if (!socket.destroyed && socket.writable) {
          socket.write(data);
        }
      },
    };

    let disconnected = false;
    const cleanup = () => {
      if (disconnected) return;
      disconnected = true;
      this.activeSockets.delete(socket);
      this.options.onClientDisconnect?.(fiveTupleKey);
    };

    socket.on('data', (chunk: Buffer) => {
      let frames;
      try {
        frames = framer.push(chunk);
      } catch (err) {
        if (err instanceof FramingError) {
          this.options.onError?.(err);
        }
        socket.destroy();
        return;
      }
      for (const frame of frames) {
        this.options.onPacket(frame.data, frame.kind, ctx);
      }
    });

    socket.on('error', (err) => {
      this.options.onError?.(err);
    });
    socket.on('close', cleanup);
  }

  private bindTcp(host: string, port: number): Promise<net.Server> {
    return new Promise((resolve, reject) => {
      const server = net.createServer((socket) => {
        this.attachStreamSocket(socket, 'tcp');
      });
      const onError = (err: Error) => {
        server.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        server.removeListener('error', onError);
        server.on('error', (err) => this.options.onError?.(err));
        resolve(server);
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(port, host);
    });
  }

  private bindTls(tlsConfig: TlsConfig, host: string, port: number): Promise<tls.Server> {
    return new Promise((resolve, reject) => {
      const server = tls.createServer(
        {
          cert: tlsConfig.cert,
          key: tlsConfig.key,
          ca: tlsConfig.ca,
          passphrase: tlsConfig.passphrase,
        },
        (socket) => {
          this.attachStreamSocket(socket, 'tls');
        },
      );
      const onError = (err: Error) => {
        server.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        server.removeListener('error', onError);
        server.on('error', (err) => this.options.onError?.(err));
        server.on('tlsClientError', (err) => this.options.onError?.(err));
        resolve(server);
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(port, host);
    });
  }

  async close(): Promise<void> {
    const closers: Promise<void>[] = [];

    for (const socket of this.activeSockets) {
      socket.destroy();
    }
    this.activeSockets.clear();

    if (this.udpSocket) {
      const sock = this.udpSocket;
      this.udpSocket = undefined;
      closers.push(
        new Promise((resolve) => {
          try {
            sock.close(() => resolve());
          } catch {
            resolve();
          }
        }),
      );
    }

    if (this.udp6Socket) {
      const sock = this.udp6Socket;
      this.udp6Socket = undefined;
      closers.push(
        new Promise((resolve) => {
          try {
            sock.close(() => resolve());
          } catch {
            resolve();
          }
        }),
      );
    }

    if (this.tcpServer) {
      const srv = this.tcpServer;
      this.tcpServer = undefined;
      closers.push(
        new Promise((resolve) => {
          try {
            srv.close(() => resolve());
          } catch {
            resolve();
          }
        }),
      );
    }

    if (this.tlsServer) {
      const srv = this.tlsServer;
      this.tlsServer = undefined;
      closers.push(
        new Promise((resolve) => {
          try {
            srv.close(() => resolve());
          } catch {
            resolve();
          }
        }),
      );
    }

    await Promise.all(closers);
    this.listening = false;
  }
}

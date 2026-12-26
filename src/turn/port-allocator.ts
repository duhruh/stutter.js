import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { IpFamily } from '../protocol/address.js';
import { DEFAULT_RESERVATION_LIFETIME } from '../protocol/constants.js';

export class InsufficientCapacityError extends Error {
  constructor(message = 'Insufficient relay port capacity') {
    super(message);
    this.name = 'InsufficientCapacityError';
  }
}

export interface AllocatedRelaySocket {
  socket: dgram.Socket;
  port: number;
  family: IpFamily;
  reservationToken?: Buffer;
}

interface PortReservation {
  socket: dgram.Socket;
  port: number;
  family: IpFamily;
  timer: NodeJS.Timeout;
}

export interface PortAllocatorOptions {
  relayIp?: string;
  relayIpv6?: string;
  minPort?: number;
  maxPort?: number;
  reservationLifetimeSeconds?: number;
}

const MAX_BIND_ATTEMPTS = 256;

/**
 * Allocates real OS UDP relay sockets within a configured port range, supporting
 * RFC 8656 §7.1 EVEN-PORT (R=0 and R=1) and RESERVATION-TOKEN redemption.
 */
export class PortAllocator {
  private readonly relayIp: string;
  private readonly relayIpv6?: string;
  private readonly minPort: number;
  private readonly maxPort: number;
  private readonly reservationLifetimeMs: number;
  private readonly reservations = new Map<string, PortReservation>();
  private nextCandidatePort: number;

  constructor(options: PortAllocatorOptions = {}) {
    this.relayIp = options.relayIp ?? '0.0.0.0';
    this.relayIpv6 = options.relayIpv6;
    this.minPort = options.minPort ?? 49152;
    this.maxPort = options.maxPort ?? 65535;
    this.reservationLifetimeMs =
      (options.reservationLifetimeSeconds ?? DEFAULT_RESERVATION_LIFETIME) * 1000;

    if (this.minPort < 1 || this.maxPort > 65535 || this.minPort > this.maxPort) {
      throw new RangeError(`Invalid relay port range: ${this.minPort}..${this.maxPort}`);
    }
    this.nextCandidatePort = this.minPort;
  }

  get defaultRelayIp(): string {
    return this.relayIp;
  }

  get defaultRelayIpv6(): string | undefined {
    return this.relayIpv6;
  }

  get reservationCount(): number {
    return this.reservations.size;
  }

  private getBindHost(family: IpFamily): string {
    if (family === 'IPv6') {
      if (!this.relayIpv6) {
        throw new InsufficientCapacityError('IPv6 relay address is not configured');
      }
      return this.relayIpv6;
    }
    return this.relayIp;
  }

  private tryBind(family: IpFamily, port: number): Promise<dgram.Socket> {
    const socketType = family === 'IPv6' ? 'udp6' : 'udp4';
    const host = this.getBindHost(family);

    return new Promise((resolve, reject) => {
      const socket = dgram.createSocket({ type: socketType, ipv6Only: family === 'IPv6' });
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
        resolve(socket);
      };
      socket.once('error', onError);
      socket.once('listening', onListening);
      socket.bind(port, host);
    });
  }

  private advanceCandidate(step = 1): number {
    const port = this.nextCandidatePort;
    this.nextCandidatePort += step;
    if (this.nextCandidatePort > this.maxPort) {
      this.nextCandidatePort = this.minPort;
    }
    return port;
  }

  private advanceToEvenCandidate(): number {
    if (this.nextCandidatePort % 2 !== 0) {
      this.nextCandidatePort++;
      if (this.nextCandidatePort > this.maxPort) {
        this.nextCandidatePort = this.minPort % 2 === 0 ? this.minPort : this.minPort + 1;
      }
    }
    if (this.nextCandidatePort > this.maxPort) {
      throw new InsufficientCapacityError('No even ports available in configured range');
    }
    const port = this.nextCandidatePort;
    this.nextCandidatePort += 2;
    if (this.nextCandidatePort > this.maxPort) {
      this.nextCandidatePort = this.minPort % 2 === 0 ? this.minPort : this.minPort + 1;
    }
    return port;
  }

  /**
   * Allocates a standard UDP relay socket of the requested IP family.
   */
  async allocate(family: IpFamily = 'IPv4'): Promise<AllocatedRelaySocket> {
    const rangeSize = this.maxPort - this.minPort + 1;
    const attempts = Math.min(rangeSize, MAX_BIND_ATTEMPTS);

    for (let i = 0; i < attempts; i++) {
      const candidate = this.advanceCandidate(1);
      try {
        const socket = await this.tryBind(family, candidate);
        return { socket, port: socket.address().port, family };
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === 'EADDRINUSE' || code === 'EACCES') {
          continue;
        }
        throw err;
      }
    }
    throw new InsufficientCapacityError();
  }

  /**
   * Allocates an even-numbered UDP relay port. When `reserveNext` is true, also
   * binds `N + 1` and stores it under a random 8-byte reservation token.
   */
  async allocateEvenPort(
    family: IpFamily = 'IPv4',
    reserveNext = false,
  ): Promise<AllocatedRelaySocket> {
    const firstEven = this.minPort % 2 === 0 ? this.minPort : this.minPort + 1;
    const lastEven = reserveNext
      ? this.maxPort % 2 === 0
        ? this.maxPort - 2
        : this.maxPort - 1
      : this.maxPort % 2 === 0
        ? this.maxPort
        : this.maxPort - 1;

    if (firstEven > lastEven) {
      throw new InsufficientCapacityError('No suitable even port range available');
    }

    const totalEvenPairs = Math.floor((lastEven - firstEven) / 2) + 1;
    const attempts = Math.min(totalEvenPairs, MAX_BIND_ATTEMPTS);

    for (let i = 0; i < attempts; i++) {
      let port = this.advanceToEvenCandidate();
      if (reserveNext && port + 1 > this.maxPort) {
        port = firstEven;
      }

      let primarySocket: dgram.Socket | undefined;
      try {
        primarySocket = await this.tryBind(family, port);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === 'EADDRINUSE' || code === 'EACCES') {
          continue;
        }
        throw err;
      }

      if (!reserveNext) {
        return { socket: primarySocket, port, family };
      }

      try {
        const reservedSocket = await this.tryBind(family, port + 1);
        const token = crypto.randomBytes(8);
        const tokenHex = token.toString('hex');

        const timer = setTimeout(() => {
          this.dropReservation(tokenHex);
        }, this.reservationLifetimeMs);
        timer.unref();

        this.reservations.set(tokenHex, {
          socket: reservedSocket,
          port: port + 1,
          family,
          timer,
        });

        return {
          socket: primarySocket,
          port,
          family,
          reservationToken: token,
        };
      } catch (err) {
        try {
          primarySocket.close();
        } catch {
          // ignore
        }
        const code = (err as NodeJS.ErrnoException).code;
        if (code === 'EADDRINUSE' || code === 'EACCES') {
          continue;
        }
        throw err;
      }
    }

    throw new InsufficientCapacityError('Unable to allocate even port pair');
  }

  /**
   * Redeems a previously issued 8-byte RESERVATION-TOKEN.
   */
  redeemReservation(token: Buffer): AllocatedRelaySocket {
    const tokenHex = token.toString('hex');
    const reservation = this.reservations.get(tokenHex);
    if (!reservation) {
      throw new InsufficientCapacityError('Reservation token is invalid or expired');
    }
    this.reservations.delete(tokenHex);
    clearTimeout(reservation.timer);
    return {
      socket: reservation.socket,
      port: reservation.port,
      family: reservation.family,
    };
  }

  private dropReservation(tokenHex: string): void {
    const reservation = this.reservations.get(tokenHex);
    if (!reservation) {
      return;
    }
    this.reservations.delete(tokenHex);
    clearTimeout(reservation.timer);
    try {
      reservation.socket.close();
    } catch {
      // ignore
    }
  }

  /**
   * Closes all pending reserved sockets and clears their timers.
   */
  closeAllReservations(): void {
    for (const tokenHex of [...this.reservations.keys()]) {
      this.dropReservation(tokenHex);
    }
  }
}

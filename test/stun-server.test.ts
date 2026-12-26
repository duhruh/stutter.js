import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';
import {
  AttributeType,
  MessageClass,
  StreamFramer,
  StunErrorCode,
  StunMethod,
  StunServer,
  createTransactionId,
  decodeStunMessage,
  deriveShortTermKey,
  encodeStunMessage,
  getAttribute,
  verifyFingerprint,
  verifyMessageIntegrity,
} from '../src/index.js';
import { loadTestTlsFixtures } from './fixtures/tls.js';

function udpRequest(socket: dgram.Socket, port: number, host: string, packet: Buffer, timeoutMs = 1500): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.removeListener('message', onMsg);
      reject(new Error(`UDP request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    const onMsg = (msg: Buffer) => {
      clearTimeout(timer);
      resolve(msg);
    };
    socket.once('message', onMsg);
    socket.send(packet, port, host, (err) => {
      if (err) {
        clearTimeout(timer);
        socket.removeListener('message', onMsg);
        reject(err);
      }
    });
  });
}

function waitForNoUdpMessage(socket: dgram.Socket, waitMs = 150): Promise<void> {
  return new Promise((resolve, reject) => {
    const onMsg = () => {
      clearTimeout(timer);
      reject(new Error('Expected packet to be silently discarded, but received a response'));
    };
    const timer = setTimeout(() => {
      socket.removeListener('message', onMsg);
      resolve();
    }, waitMs);
    socket.once('message', onMsg);
  });
}

function readStreamFrames(socket: net.Socket, count: number, timeoutMs = 1500): Promise<Buffer[]> {
  return new Promise((resolve, reject) => {
    const framer = new StreamFramer({ allowChannelData: false });
    const results: Buffer[] = [];
    const timer = setTimeout(() => {
      socket.removeListener('data', onData);
      reject(new Error(`Stream read timed out (got ${results.length}/${count})`));
    }, timeoutMs);
    const onData = (chunk: Buffer) => {
      for (const frame of framer.push(chunk)) {
        results.push(frame.data);
      }
      if (results.length >= count) {
        clearTimeout(timer);
        socket.removeListener('data', onData);
        resolve(results.slice(0, count));
      }
    };
    socket.on('data', onData);
  });
}

describe('StunServer (RFC 8489)', () => {
  it('responds to UDP Binding requests with XOR-MAPPED-ADDRESS, MAPPED-ADDRESS, SOFTWARE, and FINGERPRINT', async () => {
    const server = new StunServer({
      host: '127.0.0.1',
      port: 0,
      tcp: false,
      fingerprint: true,
      includeMappedAddress: true,
      software: 'stutter-test/1.0',
    });
    const addr = await server.listen();
    const client = dgram.createSocket('udp4');
    await new Promise<void>((r) => client.bind(0, '127.0.0.1', r));

    try {
      const txId = createTransactionId();
      const req = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        transactionId: txId,
        fingerprint: true,
      });

      const rawResp = await udpRequest(client, addr.udp!.port, '127.0.0.1', req);
      const resp = decodeStunMessage(rawResp);
      const local = client.address();

      assert.equal(resp.method, StunMethod.BINDING);
      assert.equal(resp.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.deepEqual(resp.transactionId, txId);
      assert.deepEqual(getAttribute(resp, AttributeType.XOR_MAPPED_ADDRESS)?.value, {
        address: '127.0.0.1',
        port: local.port,
        family: 'IPv4',
      });
      assert.deepEqual(getAttribute(resp, AttributeType.MAPPED_ADDRESS)?.value, {
        address: '127.0.0.1',
        port: local.port,
        family: 'IPv4',
      });
      assert.equal(getAttribute(resp, AttributeType.SOFTWARE)?.value, 'stutter-test/1.0');
      assert.ok(verifyFingerprint(resp.raw, resp.fingerprintOffset!));

      // Retransmission hits UDP transaction cache and returns identical bytes
      const cachedResp = await udpRequest(client, addr.udp!.port, '127.0.0.1', req);
      assert.deepEqual(cachedResp, rawResp);
    } finally {
      client.close();
      await server.close();
    }
  });

  it('silently discards packets with invalid FINGERPRINT and handles Binding Indications', async () => {
    let indicationReceived = false;
    const server = new StunServer({
      host: '127.0.0.1',
      port: 0,
      tcp: false,
    });
    server.on('indication', () => {
      indicationReceived = true;
    });
    const addr = await server.listen();
    const client = dgram.createSocket('udp4');
    await new Promise<void>((r) => client.bind(0, '127.0.0.1', r));

    try {
      const badFp = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        fingerprint: true,
      });
      badFp[badFp.length - 1] ^= 0xff;
      const silentPromise = waitForNoUdpMessage(client, 150);
      client.send(badFp, addr.udp!.port, '127.0.0.1');
      await silentPromise;

      const indication = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.INDICATION,
      });
      const silentInd = waitForNoUdpMessage(client, 150);
      client.send(indication, addr.udp!.port, '127.0.0.1');
      await silentInd;
      assert.equal(indicationReceived, true);
    } finally {
      client.close();
      await server.close();
    }
  });

  it('handles unknown comprehension-required attributes with 420 and optional 300 Try Alternate', async () => {
    const server = new StunServer({
      host: '127.0.0.1',
      port: 0,
      tcp: false,
    });
    const addr = await server.listen();
    const client = dgram.createSocket('udp4');
    await new Promise<void>((r) => client.bind(0, '127.0.0.1', r));

    const altServer = new StunServer({
      host: '127.0.0.1',
      port: 0,
      tcp: false,
      alternateServer: { address: '203.0.113.5', port: 3478, family: 'IPv4' },
    });
    const altAddr = await altServer.listen();

    try {
      const req = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        attributes: [{ type: 0x0055, rawValue: Buffer.from('abcd') }],
      });
      const resp = decodeStunMessage(await udpRequest(client, addr.udp!.port, '127.0.0.1', req));
      assert.equal(resp.messageClass, MessageClass.ERROR_RESPONSE);
      assert.equal(getAttribute(resp, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.UNKNOWN_ATTRIBUTE);
      assert.deepEqual(getAttribute(resp, AttributeType.UNKNOWN_ATTRIBUTES)?.value, [0x0055]);

      const redirectReq = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
      });
      const redirectResp = decodeStunMessage(
        await udpRequest(client, altAddr.udp!.port, '127.0.0.1', redirectReq),
      );
      assert.equal(getAttribute(redirectResp, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.TRY_ALTERNATE);
      assert.deepEqual(getAttribute(redirectResp, AttributeType.ALTERNATE_SERVER)?.value, {
        address: '203.0.113.5',
        port: 3478,
        family: 'IPv4',
      });
    } finally {
      client.close();
      await server.close();
      await altServer.close();
    }
  });

  it('handles fragmented and pipelined TCP Binding requests', async () => {
    const server = new StunServer({
      host: '127.0.0.1',
      port: 0,
      udp: false,
      tcp: true,
    });
    const addr = await server.listen();
    const socket = net.createConnection({ host: '127.0.0.1', port: addr.tcp!.port });
    await new Promise<void>((r) => socket.once('connect', r));

    try {
      const tx1 = createTransactionId();
      const tx2 = createTransactionId();
      const req1 = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        transactionId: tx1,
      });
      const req2 = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        transactionId: tx2,
      });
      const both = Buffer.concat([req1, req2]);
      const respPromise = readStreamFrames(socket, 2);

      // Send split across arbitrary byte boundaries
      socket.write(both.subarray(0, 7));
      await new Promise((r) => setTimeout(r, 15));
      socket.write(both.subarray(7, 25));
      await new Promise((r) => setTimeout(r, 15));
      socket.write(both.subarray(25));

      const [r1, r2] = (await respPromise).map(decodeStunMessage);
      assert.deepEqual(r1.transactionId, tx1);
      assert.deepEqual(r2.transactionId, tx2);
      assert.equal(getAttribute(r1, AttributeType.XOR_MAPPED_ADDRESS)?.value.port, socket.localPort);
      assert.equal(getAttribute(r2, AttributeType.XOR_MAPPED_ADDRESS)?.value.port, socket.localPort);
    } finally {
      socket.destroy();
      await server.close();
    }
  });

  it('handles STUNS over TLS and short-term authenticated Binding requests', async () => {
    const { cert, key } = loadTestTlsFixtures();
    const server = new StunServer({
      host: '127.0.0.1',
      port: 0,
      udp: false,
      tcp: false,
      tls: { cert, key, port: 0, host: '127.0.0.1' },
      auth: { mode: 'short-term', credentials: { bob: 'bobpass' } },
    });
    const addr = await server.listen();

    const socket = tls.connect({
      host: '127.0.0.1',
      port: addr.tls!.port,
      rejectUnauthorized: false,
    });
    await new Promise<void>((r, rej) => {
      socket.once('secureConnect', r);
      socket.once('error', rej);
    });

    try {
      const hmacKey = deriveShortTermKey('bobpass');
      const req = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        attributes: [{ type: AttributeType.USERNAME, value: 'bob' }],
        integrity: { key: hmacKey, algorithm: 'sha256' },
      });
      const respPromise = readStreamFrames(socket, 1);
      socket.write(req);
      const [rawResp] = await respPromise;
      const resp = decodeStunMessage(rawResp);
      assert.equal(resp.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.ok(
        verifyMessageIntegrity(
          resp.raw,
          resp.messageIntegritySha256Offset!,
          resp.messageIntegritySha256Value!,
          hmacKey,
          'sha256',
        ),
      );
      assert.equal(getAttribute(resp, AttributeType.XOR_MAPPED_ADDRESS)?.value.port, socket.localPort);
    } finally {
      socket.destroy();
      await server.close();
    }
  });

  it('supports IPv6 Binding requests when ipv6 listener is enabled', async (t) => {
    const server = new StunServer({
      host: '::1',
      port: 0,
      udp: true,
      tcp: false,
    });
    let addr;
    try {
      addr = await server.listen();
    } catch {
      t.skip('IPv6 loopback not available on this host');
      return;
    }

    const client = dgram.createSocket('udp6');
    await new Promise<void>((r) => client.bind(0, '::1', r));

    try {
      const req = encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
      });
      const resp = decodeStunMessage(await udpRequest(client, addr.udp!.port, '::1', req));
      assert.equal(resp.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.deepEqual(getAttribute(resp, AttributeType.XOR_MAPPED_ADDRESS)?.value, {
        address: '::1',
        port: client.address().port,
        family: 'IPv6',
      });
    } finally {
      client.close();
      await server.close();
    }
  });
});

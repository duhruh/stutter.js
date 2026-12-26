import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';
import {
  AddressFamily,
  AttributeType,
  MessageClass,
  PasswordAlgorithmId,
  StreamFramer,
  StunErrorCode,
  StunMethod,
  StunMessage,
  TransportProtocol,
  TurnServer,
  computeUserhash,
  createTransactionId,
  decodeChannelData,
  decodeStunMessage,
  deriveLongTermKeyMd5,
  deriveLongTermKeySha256,
  encodeChannelData,
  encodeStunMessage,
  getAttribute,
  verifyMessageIntegrity,
} from '../src/index.js';
import { loadTestTlsFixtures } from './fixtures/tls.js';

function udpSendAndWait(socket: dgram.Socket, port: number, host: string, packet: Buffer, timeoutMs = 1500): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.removeListener('message', onMsg);
      reject(new Error(`UDP wait timed out after ${timeoutMs}ms`));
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

function waitUdpMessage(socket: dgram.Socket, timeoutMs = 1500): Promise<{ data: Buffer; rinfo: dgram.RemoteInfo }> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.removeListener('message', onMsg);
      reject(new Error(`UDP message wait timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    const onMsg = (data: Buffer, rinfo: dgram.RemoteInfo) => {
      clearTimeout(timer);
      resolve({ data, rinfo });
    };
    socket.once('message', onMsg);
  });
}

function expectNoUdpMessage(socket: dgram.Socket, waitMs = 150): Promise<void> {
  return new Promise((resolve, reject) => {
    const onMsg = () => {
      clearTimeout(timer);
      reject(new Error('Expected no UDP message, but received one'));
    };
    const timer = setTimeout(() => {
      socket.removeListener('message', onMsg);
      resolve();
    }, waitMs);
    socket.once('message', onMsg);
  });
}

function createStreamReader(socket: net.Socket) {
  const framer = new StreamFramer({ allowChannelData: true });
  const queue: Array<{ kind: 'stun' | 'channel'; data: Buffer }> = [];
  const waiters: Array<(frame: { kind: 'stun' | 'channel'; data: Buffer }) => void> = [];

  socket.on('data', (chunk: Buffer) => {
    for (const frame of framer.push(chunk)) {
      const waiter = waiters.shift();
      if (waiter) {
        waiter(frame);
      } else {
        queue.push(frame);
      }
    }
  });

  return {
    next(timeoutMs = 1500): Promise<{ kind: 'stun' | 'channel'; data: Buffer }> {
      if (queue.length > 0) {
        return Promise.resolve(queue.shift()!);
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const idx = waiters.indexOf(onFrame);
          if (idx >= 0) waiters.splice(idx, 1);
          reject(new Error(`Stream frame timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        const onFrame = (frame: { kind: 'stun' | 'channel'; data: Buffer }) => {
          clearTimeout(timer);
          resolve(frame);
        };
        waiters.push(onFrame);
      });
    },
  };
}

async function getChallenge(
  client: dgram.Socket,
  port: number,
): Promise<{ realm: string; nonce: string }> {
  const unauth = encodeStunMessage({
    method: StunMethod.ALLOCATE,
    messageClass: MessageClass.REQUEST,
    attributes: [{ type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP }],
  });
  const resp = decodeStunMessage(await udpSendAndWait(client, port, '127.0.0.1', unauth));
  assert.equal(resp.messageClass, MessageClass.ERROR_RESPONSE);
  assert.equal(getAttribute(resp, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.UNAUTHORIZED);
  return {
    realm: getAttribute(resp, AttributeType.REALM)!.value,
    nonce: getAttribute(resp, AttributeType.NONCE)!.value,
  };
}

function authAttrs(username: string, realm: string, nonce: string) {
  return [
    { type: AttributeType.USERNAME as const, value: username },
    { type: AttributeType.REALM as const, value: realm },
    { type: AttributeType.NONCE as const, value: nonce },
  ];
}

describe('TurnServer (RFC 8656 / RFC 5766 / RFC 6156)', () => {
  it('supports full UDP TURN lifecycle: unauth Binding, Allocate, Permission, Send/Data, ChannelBind/ChannelData, Refresh delete', async () => {
    const server = new TurnServer({
      host: '127.0.0.1',
      relayIp: '127.0.0.1',
      port: 0,
      tcp: false,
      minPort: 50000,
      maxPort: 50100,
      auth: {
        mode: 'long-term',
        realm: 'turn.test',
        credentials: { alice: 'secret', bob: 'other' },
      },
    });
    const addr = await server.listen();
    const port = addr.udp!.port;

    const client = dgram.createSocket('udp4');
    const peer = dgram.createSocket('udp4');
    const peer2 = dgram.createSocket('udp4');
    await Promise.all([
      new Promise<void>((r) => client.bind(0, '127.0.0.1', r)),
      new Promise<void>((r) => peer.bind(0, '127.0.0.1', r)),
      new Promise<void>((r) => peer2.bind(0, '127.0.0.1', r)),
    ]);

    try {
      // 1. Unauthenticated STUN Binding is allowed per RFC 8656 §6
      const bindResp = decodeStunMessage(
        await udpSendAndWait(
          client,
          port,
          '127.0.0.1',
          encodeStunMessage({ method: StunMethod.BINDING, messageClass: MessageClass.REQUEST }),
        ),
      );
      assert.equal(bindResp.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.equal(getAttribute(bindResp, AttributeType.XOR_MAPPED_ADDRESS)?.value.port, client.address().port);

      // 2. Get 401 challenge & Allocate using MD5/HMAC-SHA1
      const { realm, nonce } = await getChallenge(client, port);
      const key = deriveLongTermKeyMd5('alice', realm, 'secret');
      const allocTxId = createTransactionId();
      const allocReq = encodeStunMessage({
        method: StunMethod.ALLOCATE,
        messageClass: MessageClass.REQUEST,
        transactionId: allocTxId,
        attributes: [
          ...authAttrs('alice', realm, nonce),
          { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
          { type: AttributeType.LIFETIME, value: 900 },
        ],
        integrity: { key, algorithm: 'sha1' },
      });
      const allocRaw = await udpSendAndWait(client, port, '127.0.0.1', allocReq);
      const allocResp = decodeStunMessage(allocRaw);
      assert.equal(allocResp.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.ok(
        verifyMessageIntegrity(
          allocResp.raw,
          allocResp.messageIntegrityOffset!,
          allocResp.messageIntegrityValue!,
          key,
          'sha1',
        ),
      );
      const relayed = getAttribute(allocResp, AttributeType.XOR_RELAYED_ADDRESS)!.value;
      assert.equal(relayed.address, '127.0.0.1');
      assert.ok(relayed.port >= 50000 && relayed.port <= 50100);
      assert.equal(getAttribute(allocResp, AttributeType.LIFETIME)?.value, 900);
      assert.equal(server.allocationCount, 1);

      // 3. Allocate retransmission with same txId returns identical cached response
      const allocRetry = await udpSendAndWait(client, port, '127.0.0.1', allocReq);
      assert.deepEqual(allocRetry, allocRaw);

      // 4. Duplicate Allocate with new txId -> 437 Allocation Mismatch
      const allocConflict = decodeStunMessage(
        await udpSendAndWait(
          client,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.ALLOCATE,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(getAttribute(allocConflict, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.ALLOCATION_MISMATCH);

      // 5. Unpermitted peer traffic is silently dropped
      const dropPromise = expectNoUdpMessage(client, 120);
      peer.send(Buffer.from('blocked'), relayed.port, relayed.address);
      await dropPromise;

      // 6. CreatePermission (IP-only permission allows both peer and peer2 on 127.0.0.1)
      const permResp = decodeStunMessage(
        await udpSendAndWait(
          client,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.CREATE_PERMISSION,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              {
                type: AttributeType.XOR_PEER_ADDRESS,
                value: { address: '127.0.0.1', port: peer.address().port, family: 'IPv4' },
              },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(permResp.messageClass, MessageClass.SUCCESS_RESPONSE);

      // 7. Send indication -> Peer receives raw UDP payload
      const peerRecv = waitUdpMessage(peer);
      client.send(
        encodeStunMessage({
          method: StunMethod.SEND,
          messageClass: MessageClass.INDICATION,
          attributes: [
            {
              type: AttributeType.XOR_PEER_ADDRESS,
              value: { address: '127.0.0.1', port: peer.address().port, family: 'IPv4' },
            },
            { type: AttributeType.DATA, value: Buffer.from('ping-via-send') },
          ],
        }),
        port,
        '127.0.0.1',
      );
      const fromRelay = await peerRecv;
      assert.equal(fromRelay.data.toString(), 'ping-via-send');
      assert.equal(fromRelay.rinfo.port, relayed.port);

      // 8. Peer -> Client arrives as Data indication (and peer2 also works due to IP-only permission)
      const dataIndPromise = waitUdpMessage(client);
      peer2.send(Buffer.from('pong-from-peer2'), relayed.port, relayed.address);
      const dataInd = decodeStunMessage((await dataIndPromise).data);
      assert.equal(dataInd.method, StunMethod.DATA);
      assert.equal(dataInd.messageClass, MessageClass.INDICATION);
      assert.equal(getAttribute(dataInd, AttributeType.DATA)?.value.toString(), 'pong-from-peer2');
      assert.equal(getAttribute(dataInd, AttributeType.XOR_PEER_ADDRESS)?.value.port, peer2.address().port);

      // 9. ChannelBind validation: out of RFC 8656 range (0x5000) -> 400 Bad Request
      const badCh = decodeStunMessage(
        await udpSendAndWait(
          client,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.CHANNEL_BIND,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              { type: AttributeType.CHANNEL_NUMBER, value: 0x5000 },
              {
                type: AttributeType.XOR_PEER_ADDRESS,
                value: { address: '127.0.0.1', port: peer.address().port, family: 'IPv4' },
              },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(getAttribute(badCh, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.BAD_REQUEST);

      // 10. ChannelBind 0x4000 to peer
      const bindOk = decodeStunMessage(
        await udpSendAndWait(
          client,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.CHANNEL_BIND,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              { type: AttributeType.CHANNEL_NUMBER, value: 0x4000 },
              {
                type: AttributeType.XOR_PEER_ADDRESS,
                value: { address: '127.0.0.1', port: peer.address().port, family: 'IPv4' },
              },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(bindOk.messageClass, MessageClass.SUCCESS_RESPONSE);

      // 11. ChannelBind bijection check: binding 0x4000 to peer2 -> 400
      const chConflict = decodeStunMessage(
        await udpSendAndWait(
          client,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.CHANNEL_BIND,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              { type: AttributeType.CHANNEL_NUMBER, value: 0x4000 },
              {
                type: AttributeType.XOR_PEER_ADDRESS,
                value: { address: '127.0.0.1', port: peer2.address().port, family: 'IPv4' },
              },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(getAttribute(chConflict, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.BAD_REQUEST);

      // 12. Bidirectional ChannelData relay
      const peerChRecv = waitUdpMessage(peer);
      client.send(encodeChannelData(0x4000, Buffer.from('ch-up'), false), port, '127.0.0.1');
      assert.equal((await peerChRecv).data.toString(), 'ch-up');

      const clientChRecv = waitUdpMessage(client);
      peer.send(Buffer.from('ch-down'), relayed.port, relayed.address);
      const chDown = decodeChannelData((await clientChRecv).data, false);
      assert.equal(chDown.channelNumber, 0x4000);
      assert.equal(chDown.data.toString(), 'ch-down');

      // 13. Wrong credentials on Refresh (bob trying to delete alice's allocation) -> 441
      const bobKey = deriveLongTermKeyMd5('bob', realm, 'other');
      const wrongCreds = decodeStunMessage(
        await udpSendAndWait(
          client,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.REFRESH,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('bob', realm, nonce),
              { type: AttributeType.LIFETIME, value: 0 },
            ],
            integrity: { key: bobKey, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(getAttribute(wrongCreds, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.WRONG_CREDENTIALS);
      assert.equal(server.allocationCount, 1);

      // 14. Refresh with LIFETIME=0 deletes allocation
      const delResp = decodeStunMessage(
        await udpSendAndWait(
          client,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.REFRESH,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              { type: AttributeType.LIFETIME, value: 0 },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(delResp.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.equal(getAttribute(delResp, AttributeType.LIFETIME)?.value, 0);
      assert.equal(server.allocationCount, 0);
    } finally {
      client.close();
      peer.close();
      peer2.close();
      await server.close();
    }
  });

  it('supports RFC 8489 SHA-256 + USERHASH auth, EVEN-PORT (R=1), and RESERVATION-TOKEN redemption', async () => {
    const server = new TurnServer({
      host: '127.0.0.1',
      relayIp: '127.0.0.1',
      port: 0,
      tcp: false,
      minPort: 50200,
      maxPort: 50220,
      auth: {
        mode: 'long-term',
        realm: 'turn.test',
        credentials: { alice: 'sha-secret' },
      },
    });
    const addr = await server.listen();
    const port = addr.udp!.port;

    const c1 = dgram.createSocket('udp4');
    const c2 = dgram.createSocket('udp4');
    await Promise.all([
      new Promise<void>((r) => c1.bind(0, '127.0.0.1', r)),
      new Promise<void>((r) => c2.bind(0, '127.0.0.1', r)),
    ]);

    try {
      const { realm, nonce } = await getChallenge(c1, port);
      const shaKey = deriveLongTermKeySha256('alice', realm, 'sha-secret');
      const userhash = computeUserhash('alice', realm);

      const alloc1 = decodeStunMessage(
        await udpSendAndWait(
          c1,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.ALLOCATE,
            messageClass: MessageClass.REQUEST,
            attributes: [
              { type: AttributeType.USERHASH, value: userhash },
              { type: AttributeType.REALM, value: realm },
              { type: AttributeType.NONCE, value: nonce },
              {
                type: AttributeType.PASSWORD_ALGORITHM,
                value: { algorithm: PasswordAlgorithmId.SHA256, parameters: Buffer.alloc(0) },
              },
              { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
              { type: AttributeType.EVEN_PORT, value: { reserveNext: true } },
            ],
            integrity: { key: shaKey, algorithm: 'sha256' },
          }),
        ),
      );
      assert.equal(alloc1.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.ok(
        verifyMessageIntegrity(
          alloc1.raw,
          alloc1.messageIntegritySha256Offset!,
          alloc1.messageIntegritySha256Value!,
          shaKey,
          'sha256',
        ),
      );
      const relayed1 = getAttribute(alloc1, AttributeType.XOR_RELAYED_ADDRESS)!.value;
      const token = getAttribute(alloc1, AttributeType.RESERVATION_TOKEN)!.value;
      assert.equal(relayed1.port % 2, 0);
      assert.equal(token.length, 8);

      // Redeem token on second client -> receives relayed1.port + 1
      const alloc2 = decodeStunMessage(
        await udpSendAndWait(
          c2,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.ALLOCATE,
            messageClass: MessageClass.REQUEST,
            attributes: [
              { type: AttributeType.USERHASH, value: userhash },
              { type: AttributeType.REALM, value: realm },
              { type: AttributeType.NONCE, value: nonce },
              {
                type: AttributeType.PASSWORD_ALGORITHM,
                value: { algorithm: PasswordAlgorithmId.SHA256, parameters: Buffer.alloc(0) },
              },
              { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
              { type: AttributeType.RESERVATION_TOKEN, value: token },
            ],
            integrity: { key: shaKey, algorithm: 'sha256' },
          }),
        ),
      );
      assert.equal(alloc2.messageClass, MessageClass.SUCCESS_RESPONSE);
      const relayed2 = getAttribute(alloc2, AttributeType.XOR_RELAYED_ADDRESS)!.value;
      assert.equal(relayed2.port, relayed1.port + 1);
    } finally {
      c1.close();
      c2.close();
      await server.close();
    }
  });

  it('enforces TURN error codes: 400, 403, 420, 440, 442, 443, 486', async () => {
    const server = new TurnServer({
      host: '127.0.0.1',
      relayIp: '127.0.0.1',
      port: 0,
      tcp: false,
      minPort: 50300,
      maxPort: 50320,
      maxAllocationsPerUser: 1,
      deniedPeerCidrs: ['198.51.100.0/24'],
      auth: {
        mode: 'long-term',
        realm: 'turn.test',
        credentials: { alice: 'pw' },
      },
    });
    const addr = await server.listen();
    const port = addr.udp!.port;

    const c1 = dgram.createSocket('udp4');
    const c2 = dgram.createSocket('udp4');
    await Promise.all([
      new Promise<void>((r) => c1.bind(0, '127.0.0.1', r)),
      new Promise<void>((r) => c2.bind(0, '127.0.0.1', r)),
    ]);

    try {
      const { realm, nonce } = await getChallenge(c1, port);
      const key = deriveLongTermKeyMd5('alice', realm, 'pw');

      const sendAlloc = async (client: dgram.Socket, extra: StunMessage['attributes']): Promise<StunMessage> =>
        decodeStunMessage(
          await udpSendAndWait(
            client,
            port,
            '127.0.0.1',
            encodeStunMessage({
              method: StunMethod.ALLOCATE,
              messageClass: MessageClass.REQUEST,
              attributes: [...authAttrs('alice', realm, nonce), ...extra],
              integrity: { key, algorithm: 'sha1' },
            }),
          ),
        );

      // Missing REQUESTED-TRANSPORT -> 400
      assert.equal(getAttribute(await sendAlloc(c1, []), AttributeType.ERROR_CODE)?.value.code, StunErrorCode.BAD_REQUEST);

      // Unsupported transport (TCP=6) -> 442
      assert.equal(
        getAttribute(
          await sendAlloc(c1, [{ type: AttributeType.REQUESTED_TRANSPORT, value: 6 }]),
          AttributeType.ERROR_CODE,
        )?.value.code,
        StunErrorCode.UNSUPPORTED_TRANSPORT_PROTOCOL,
      );

      // DONT-FRAGMENT -> 420
      const dfResp = await sendAlloc(c1, [
        { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
        { type: AttributeType.DONT_FRAGMENT },
      ]);
      assert.equal(getAttribute(dfResp, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.UNKNOWN_ATTRIBUTE);
      assert.deepEqual(getAttribute(dfResp, AttributeType.UNKNOWN_ATTRIBUTES)?.value, [AttributeType.DONT_FRAGMENT]);

      // IPv6 requested when IPv6 relay disabled -> 440
      assert.equal(
        getAttribute(
          await sendAlloc(c1, [
            { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
            { type: AttributeType.REQUESTED_ADDRESS_FAMILY, value: AddressFamily.IPv6 },
          ]),
          AttributeType.ERROR_CODE,
        )?.value.code,
        StunErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED,
      );

      // Valid allocation on c1
      const ok = await sendAlloc(c1, [{ type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP }]);
      assert.equal(ok.messageClass, MessageClass.SUCCESS_RESPONSE);

      // Quota reached on c2 -> 486
      assert.equal(
        getAttribute(
          await sendAlloc(c2, [{ type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP }]),
          AttributeType.ERROR_CODE,
        )?.value.code,
        StunErrorCode.ALLOCATION_QUOTA_REACHED,
      );

      // CreatePermission denied CIDR -> 403 Forbidden
      const deniedPerm = decodeStunMessage(
        await udpSendAndWait(
          c1,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.CREATE_PERMISSION,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              { type: AttributeType.XOR_PEER_ADDRESS, value: { address: '198.51.100.42', port: 9000, family: 'IPv4' } },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(getAttribute(deniedPerm, AttributeType.ERROR_CODE)?.value.code, StunErrorCode.FORBIDDEN);

      // CreatePermission with IPv6 peer on IPv4 allocation -> 443
      const mismatchPerm = decodeStunMessage(
        await udpSendAndWait(
          c1,
          port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.CREATE_PERMISSION,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              { type: AttributeType.XOR_PEER_ADDRESS, value: { address: '2001:db8::1', port: 9000, family: 'IPv6' } },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(
        getAttribute(mismatchPerm, AttributeType.ERROR_CODE)?.value.code,
        StunErrorCode.PEER_ADDRESS_FAMILY_MISMATCH,
      );
    } finally {
      c1.close();
      c2.close();
      await server.close();
    }
  });

  it('relays padded odd-length ChannelData over TCP and cleans up allocation on disconnect', async () => {
    const server = new TurnServer({
      host: '127.0.0.1',
      relayIp: '127.0.0.1',
      port: 0,
      udp: false,
      tcp: true,
      minPort: 50400,
      maxPort: 50420,
      auth: { mode: 'long-term', realm: 'turn.test', credentials: { alice: 'pw' } },
    });
    const addr = await server.listen();

    const socket = net.createConnection({ host: '127.0.0.1', port: addr.tcp!.port });
    const reader = createStreamReader(socket);
    const peer = dgram.createSocket('udp4');
    await Promise.all([
      new Promise<void>((r) => socket.once('connect', r)),
      new Promise<void>((r) => peer.bind(0, '127.0.0.1', r)),
    ]);

    try {
      // Challenge
      socket.write(
        encodeStunMessage({
          method: StunMethod.ALLOCATE,
          messageClass: MessageClass.REQUEST,
          attributes: [{ type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP }],
        }),
      );
      const chResp = decodeStunMessage((await reader.next()).data);
      const realm = getAttribute(chResp, AttributeType.REALM)!.value;
      const nonce = getAttribute(chResp, AttributeType.NONCE)!.value;
      const key = deriveLongTermKeyMd5('alice', realm, 'pw');

      // Allocate
      socket.write(
        encodeStunMessage({
          method: StunMethod.ALLOCATE,
          messageClass: MessageClass.REQUEST,
          attributes: [
            ...authAttrs('alice', realm, nonce),
            { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
          ],
          integrity: { key, algorithm: 'sha1' },
        }),
      );
      const allocResp = decodeStunMessage((await reader.next()).data);
      const relayed = getAttribute(allocResp, AttributeType.XOR_RELAYED_ADDRESS)!.value;
      assert.equal(server.allocationCount, 1);

      // ChannelBind 0x4005 to peer
      socket.write(
        encodeStunMessage({
          method: StunMethod.CHANNEL_BIND,
          messageClass: MessageClass.REQUEST,
          attributes: [
            ...authAttrs('alice', realm, nonce),
            { type: AttributeType.CHANNEL_NUMBER, value: 0x4005 },
            {
              type: AttributeType.XOR_PEER_ADDRESS,
              value: { address: '127.0.0.1', port: peer.address().port, family: 'IPv4' },
            },
          ],
          integrity: { key, algorithm: 'sha1' },
        }),
      );
      const bindResp = decodeStunMessage((await reader.next()).data);
      assert.equal(bindResp.messageClass, MessageClass.SUCCESS_RESPONSE);

      // Odd-length (5 bytes) ChannelData client -> peer (padded to 12 bytes on TCP)
      const peerRecv = waitUdpMessage(peer);
      const frameOut = encodeChannelData(0x4005, Buffer.from('hello'), true);
      assert.equal(frameOut.length, 12);
      socket.write(frameOut);
      assert.equal((await peerRecv).data.toString(), 'hello');

      // Odd-length (3 bytes) ChannelData peer -> client (padded to 8 bytes on TCP)
      const chInPromise = reader.next();
      peer.send(Buffer.from('hey'), relayed.port, relayed.address);
      const chIn = await chInPromise;
      assert.equal(chIn.kind, 'channel');
      assert.equal(chIn.data.length, 8);
      const decoded = decodeChannelData(chIn.data, true);
      assert.equal(decoded.channelNumber, 0x4005);
      assert.equal(decoded.data.toString(), 'hey');

      // Disconnect automatically removes allocation
      const deletedPromise = new Promise<void>((resolve) => {
        server.once('allocationDeleted', () => resolve());
      });
      socket.destroy();
      await deletedPromise;
      assert.equal(server.allocationCount, 0);
    } finally {
      socket.destroy();
      peer.close();
      await server.close();
    }
  });

  it('supports TURNS over TLS', async () => {
    const { cert, key } = loadTestTlsFixtures();
    const server = new TurnServer({
      host: '127.0.0.1',
      relayIp: '127.0.0.1',
      port: 0,
      udp: false,
      tcp: false,
      tls: { cert, key, port: 0, host: '127.0.0.1' },
      minPort: 50500,
      maxPort: 50520,
      auth: { mode: 'long-term', realm: 'turns.test', credentials: { tlsuser: 'tlspass' } },
    });
    const addr = await server.listen();

    const socket = tls.connect({
      host: '127.0.0.1',
      port: addr.tls!.port,
      rejectUnauthorized: false,
    });
    const reader = createStreamReader(socket);
    await new Promise<void>((r, rej) => {
      socket.once('secureConnect', r);
      socket.once('error', rej);
    });

    try {
      socket.write(
        encodeStunMessage({
          method: StunMethod.ALLOCATE,
          messageClass: MessageClass.REQUEST,
          attributes: [{ type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP }],
        }),
      );
      const chResp = decodeStunMessage((await reader.next()).data);
      const realm = getAttribute(chResp, AttributeType.REALM)!.value;
      const nonce = getAttribute(chResp, AttributeType.NONCE)!.value;
      const hmacKey = deriveLongTermKeyMd5('tlsuser', realm, 'tlspass');

      socket.write(
        encodeStunMessage({
          method: StunMethod.ALLOCATE,
          messageClass: MessageClass.REQUEST,
          attributes: [
            ...authAttrs('tlsuser', realm, nonce),
            { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
          ],
          integrity: { key: hmacKey, algorithm: 'sha1' },
        }),
      );
      const allocResp = decodeStunMessage((await reader.next()).data);
      assert.equal(allocResp.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.equal(server.allocationCount, 1);
    } finally {
      socket.destroy();
      await server.close();
    }
  });

  it('expires allocations automatically after lifetime elapses', async () => {
    const server = new TurnServer({
      host: '127.0.0.1',
      relayIp: '127.0.0.1',
      port: 0,
      tcp: false,
      defaultLifetime: 1,
      maxLifetime: 2,
      minPort: 50600,
      maxPort: 50620,
      auth: { mode: 'long-term', realm: 'turn.test', credentials: { alice: 'pw' } },
    });
    const addr = await server.listen();
    const client = dgram.createSocket('udp4');
    await new Promise<void>((r) => client.bind(0, '127.0.0.1', r));

    try {
      const { realm, nonce } = await getChallenge(client, addr.udp!.port);
      const key = deriveLongTermKeyMd5('alice', realm, 'pw');

      const deletedPromise = new Promise<string>((resolve) => {
        server.once('allocationDeleted', (_tuple, reason) => resolve(reason));
      });

      const allocResp = decodeStunMessage(
        await udpSendAndWait(
          client,
          addr.udp!.port,
          '127.0.0.1',
          encodeStunMessage({
            method: StunMethod.ALLOCATE,
            messageClass: MessageClass.REQUEST,
            attributes: [
              ...authAttrs('alice', realm, nonce),
              { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
              { type: AttributeType.LIFETIME, value: 1 },
            ],
            integrity: { key, algorithm: 'sha1' },
          }),
        ),
      );
      assert.equal(allocResp.messageClass, MessageClass.SUCCESS_RESPONSE);
      assert.equal(server.allocationCount, 1);

      const reason = await deletedPromise;
      assert.equal(reason, 'expired');
      assert.equal(server.allocationCount, 0);
    } finally {
      client.close();
      await server.close();
    }
  });
});

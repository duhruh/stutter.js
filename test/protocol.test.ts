import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  AddressFamily,
  AttributeType,
  FramingError,
  MessageClass,
  NONCE_COOKIE,
  NonceManager,
  PasswordAlgorithmId,
  SecurityFeature,
  StreamFramer,
  StunMethod,
  TransportProtocol,
  computeUserhash,
  decodeChannelData,
  decodeMessageType,
  decodeSecurityFeatures,
  decodeStunMessage,
  deriveLongTermKeySha256,
  encodeChannelData,
  encodeMessageType,
  encodeSecurityFeatures,
  encodeStunMessage,
  getAttribute,
  ipMatchesCidr,
  isChannelData,
  isLoopbackIp,
  isStunMessage,
  isValidChannelNumber,
  normalizeIp,
  prepareOpaqueString,
  verifyFingerprint,
  verifyMessageIntegrity,
} from '../src/index.js';

describe('STUN/TURN Protocol Layer', () => {
  it('encodes and decodes RFC 8489 message types across all classes and methods', () => {
    const methods = [
      StunMethod.BINDING,
      StunMethod.ALLOCATE,
      StunMethod.REFRESH,
      StunMethod.SEND,
      StunMethod.DATA,
      StunMethod.CREATE_PERMISSION,
      StunMethod.CHANNEL_BIND,
    ];
    const classes = [
      MessageClass.REQUEST,
      MessageClass.INDICATION,
      MessageClass.SUCCESS_RESPONSE,
      MessageClass.ERROR_RESPONSE,
    ];
    for (const m of methods) {
      for (const c of classes) {
        const wire = encodeMessageType(m, c);
        assert.equal(wire & 0xc000, 0);
        assert.deepEqual(decodeMessageType(wire), { method: m, messageClass: c });
      }
    }
    assert.equal(encodeMessageType(StunMethod.BINDING, MessageClass.REQUEST), 0x0001);
    assert.equal(encodeMessageType(StunMethod.BINDING, MessageClass.SUCCESS_RESPONSE), 0x0101);
    assert.equal(encodeMessageType(StunMethod.ALLOCATE, MessageClass.REQUEST), 0x0003);
    assert.equal(encodeMessageType(StunMethod.SEND, MessageClass.INDICATION), 0x0016);
    assert.equal(encodeMessageType(StunMethod.DATA, MessageClass.INDICATION), 0x0017);
    assert.equal(encodeMessageType(StunMethod.CREATE_PERMISSION, MessageClass.REQUEST), 0x0008);
    assert.equal(encodeMessageType(StunMethod.CHANNEL_BIND, MessageClass.REQUEST), 0x0009);
  });

  it('normalizes IPv4, IPv6, IPv4-mapped IPv6, and matches CIDRs', () => {
    assert.deepEqual(normalizeIp('::ffff:192.0.2.1'), { address: '192.0.2.1', family: 'IPv4' });
    assert.deepEqual(normalizeIp('2001:0db8:0000:0000:0000:0000:0000:0001'), {
      address: '2001:db8::1',
      family: 'IPv6',
    });
    assert.equal(isLoopbackIp('127.0.0.1'), true);
    assert.equal(isLoopbackIp('127.42.0.9'), true);
    assert.equal(isLoopbackIp('::1'), true);
    assert.equal(isLoopbackIp('::ffff:127.0.0.1'), true);
    assert.equal(isLoopbackIp('192.0.2.1'), false);

    assert.equal(ipMatchesCidr('10.2.3.4', '10.0.0.0/8'), true);
    assert.equal(ipMatchesCidr('11.2.3.4', '10.0.0.0/8'), false);
    assert.equal(ipMatchesCidr('2001:db8::abcd', '2001:db8::/32'), true);
    assert.equal(ipMatchesCidr('2001:db9::1', '2001:db8::/32'), false);
    assert.equal(ipMatchesCidr('10.0.0.1', '2001:db8::/32'), false);
  });

  it('applies OpaqueString / SASLprep correctly', () => {
    assert.equal(prepareOpaqueString('The\u00ADM\u00AAtr\u2168'), 'TheMatrIX');
    assert.equal(prepareOpaqueString('foo\u00A0bar'), 'foo bar');
    assert.equal(prepareOpaqueString('a\u200Bb'), 'ab');
    assert.throws(() => prepareOpaqueString('bad\u0000user'));
    assert.throws(() => prepareOpaqueString(''));
    assert.equal(prepareOpaqueString('', { allowEmpty: true }), '');
  });

  it('round-trips all RFC 8489 & RFC 8656 attributes including SHA-256 integrity and FINGERPRINT', () => {
    const key = deriveLongTermKeySha256('alice', 'example.org', 'secret');
    const userhash = computeUserhash('alice', 'example.org');
    const token = Buffer.from('0102030405060708', 'hex');

    const packet = encodeStunMessage({
      method: StunMethod.ALLOCATE,
      messageClass: MessageClass.REQUEST,
      attributes: [
        { type: AttributeType.USERHASH, value: userhash },
        { type: AttributeType.REALM, value: 'example.org' },
        { type: AttributeType.NONCE, value: `${NONCE_COOKIE}wAAA123456` },
        {
          type: AttributeType.PASSWORD_ALGORITHMS,
          value: [
            { algorithm: PasswordAlgorithmId.SHA256, parameters: Buffer.alloc(0) },
            { algorithm: PasswordAlgorithmId.MD5, parameters: Buffer.alloc(0) },
          ],
        },
        {
          type: AttributeType.PASSWORD_ALGORITHM,
          value: { algorithm: PasswordAlgorithmId.SHA256, parameters: Buffer.alloc(0) },
        },
        { type: AttributeType.REQUESTED_TRANSPORT, value: TransportProtocol.UDP },
        { type: AttributeType.REQUESTED_ADDRESS_FAMILY, value: AddressFamily.IPv6 },
        { type: AttributeType.ADDITIONAL_ADDRESS_FAMILY, value: AddressFamily.IPv4 },
        { type: AttributeType.EVEN_PORT, value: { reserveNext: true } },
        { type: AttributeType.RESERVATION_TOKEN, value: token },
        { type: AttributeType.LIFETIME, value: 900 },
        { type: AttributeType.CHANNEL_NUMBER, value: 0x4001 },
        { type: AttributeType.XOR_PEER_ADDRESS, value: { address: '2001:db8::5', port: 5000, family: 'IPv6' } },
        { type: AttributeType.XOR_RELAYED_ADDRESS, value: { address: '198.51.100.2', port: 50000, family: 'IPv4' } },
        { type: AttributeType.DATA, value: Buffer.from('hello world') },
        { type: AttributeType.DONT_FRAGMENT },
        { type: AttributeType.SOFTWARE, value: 'stutter-test' },
        { type: AttributeType.ALTERNATE_SERVER, value: { address: '203.0.113.1', port: 3478, family: 'IPv4' } },
        { type: AttributeType.ALTERNATE_DOMAIN, value: 'turn.example.org' },
        { type: AttributeType.UNKNOWN_ATTRIBUTES, value: [0x0055, 0x0066] },
        { type: AttributeType.ADDRESS_ERROR_CODE, value: { family: AddressFamily.IPv6, code: 440, reason: 'No IPv6' } },
      ],
      integrity: [
        { key, algorithm: 'sha1' },
        { key, algorithm: 'sha256' },
      ],
      fingerprint: true,
    });

    assert.equal(isStunMessage(packet), true);
    const decoded = decodeStunMessage(packet);

    assert.deepEqual(getAttribute(decoded, AttributeType.USERHASH)?.value, userhash);
    assert.equal(getAttribute(decoded, AttributeType.REQUESTED_TRANSPORT)?.value, TransportProtocol.UDP);
    assert.equal(getAttribute(decoded, AttributeType.REQUESTED_ADDRESS_FAMILY)?.value, AddressFamily.IPv6);
    assert.deepEqual(getAttribute(decoded, AttributeType.EVEN_PORT)?.value, { reserveNext: true });
    assert.deepEqual(getAttribute(decoded, AttributeType.RESERVATION_TOKEN)?.value, token);
    assert.equal(getAttribute(decoded, AttributeType.LIFETIME)?.value, 900);
    assert.equal(getAttribute(decoded, AttributeType.CHANNEL_NUMBER)?.value, 0x4001);
    assert.deepEqual(getAttribute(decoded, AttributeType.DATA)?.value, Buffer.from('hello world'));
    assert.ok(getAttribute(decoded, AttributeType.DONT_FRAGMENT));
    assert.deepEqual(getAttribute(decoded, AttributeType.UNKNOWN_ATTRIBUTES)?.value, [0x0055, 0x0066]);

    // Verify RFC 8489 §14.6 ordering: MI < MI-SHA256 < FINGERPRINT
    assert.ok(decoded.messageIntegrityOffset! < decoded.messageIntegritySha256Offset!);
    assert.ok(decoded.messageIntegritySha256Offset! < decoded.fingerprintOffset!);

    assert.ok(
      verifyMessageIntegrity(
        decoded.raw,
        decoded.messageIntegrityOffset!,
        decoded.messageIntegrityValue!,
        key,
        'sha1',
      ),
    );
    assert.ok(
      verifyMessageIntegrity(
        decoded.raw,
        decoded.messageIntegritySha256Offset!,
        decoded.messageIntegritySha256Value!,
        key,
        'sha256',
      ),
    );
    assert.ok(verifyFingerprint(decoded.raw, decoded.fingerprintOffset!));
  });

  it('encodes and decodes RFC 8489 obMatJos2 security features and nonces', () => {
    assert.equal(encodeSecurityFeatures([SecurityFeature.PASSWORD_ALGORITHMS]), 'gAAA');
    assert.equal(
      encodeSecurityFeatures([
        SecurityFeature.PASSWORD_ALGORITHMS,
        SecurityFeature.USERNAME_ANONYMITY,
      ]),
      'wAAA',
    );
    const decoded = decodeSecurityFeatures('wAAA');
    assert.equal(decoded.has(SecurityFeature.PASSWORD_ALGORITHMS), true);
    assert.equal(decoded.has(SecurityFeature.USERNAME_ANONYMITY), true);

    let nowMs = 1_700_000_000_000;
    const mgr = new NonceManager({
      secret: 'test-secret',
      lifetimeSeconds: 60,
      securityFeatures: [SecurityFeature.PASSWORD_ALGORITHMS, SecurityFeature.USERNAME_ANONYMITY],
      now: () => nowMs,
    });

    const nonce = mgr.generate('192.0.2.1');
    assert.ok(nonce.startsWith('obMatJos2wAAA'));

    const ok = mgr.validate(nonce, '192.0.2.1');
    assert.equal(ok.valid, true);
    if (ok.valid) {
      assert.equal(ok.features.has(SecurityFeature.PASSWORD_ALGORITHMS), true);
    }

    // Wrong client IP -> invalid
    const wrongIp = mgr.validate(nonce, '198.51.100.1');
    assert.deepEqual(wrongIp, { valid: false, stale: false });

    // Expired -> stale
    nowMs += 61_000;
    const stale = mgr.validate(nonce, '192.0.2.1');
    assert.deepEqual(stale, { valid: false, stale: true });
  });

  it('ignores attributes after MESSAGE-INTEGRITY except MI-SHA256 and FINGERPRINT', () => {
    const key = Buffer.from('secret');
    const base = encodeStunMessage({
      method: StunMethod.BINDING,
      messageClass: MessageClass.REQUEST,
      attributes: [{ type: AttributeType.USERNAME, value: 'alice' }],
      integrity: { key, algorithm: 'sha1' },
    });
    // Append an injected unknown comprehension-required attribute 0x0077 after MI
    const injected = Buffer.from([0x00, 0x77, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    const combined = Buffer.concat([base, injected]);
    combined.writeUInt16BE(combined.length - 20, 2);

    const decoded = decodeStunMessage(combined);
    assert.deepEqual(decoded.unknownRequiredAttributes, []);
  });

  it('handles ChannelData range checks and TCP 4-byte padding', () => {
    assert.equal(isValidChannelNumber(0x3fff), false);
    assert.equal(isValidChannelNumber(0x4000), true);
    assert.equal(isValidChannelNumber(0x4fff), true);
    assert.equal(isValidChannelNumber(0x5000), false);
    assert.equal(isValidChannelNumber(0x5000, true), true);
    assert.equal(isValidChannelNumber(0x7ffe, true), true);
    assert.equal(isValidChannelNumber(0x7fff, true), false);

    const payload = Buffer.from('abc'); // 3 bytes
    const udpFrame = encodeChannelData(0x4001, payload, false);
    assert.equal(udpFrame.length, 7);
    assert.equal(isChannelData(udpFrame), true);
    assert.deepEqual(decodeChannelData(udpFrame, false), {
      channelNumber: 0x4001,
      length: 3,
      data: payload,
    });

    const tcpFrame = encodeChannelData(0x4001, payload, true);
    assert.equal(tcpFrame.length, 8);
    assert.deepEqual(decodeChannelData(tcpFrame, true), {
      channelNumber: 0x4001,
      length: 3,
      data: payload,
    });
  });

  it('frames split and coalesced STUN + ChannelData messages on StreamFramer', () => {
    const framer = new StreamFramer();
    const stunMsg = encodeStunMessage({
      method: StunMethod.BINDING,
      messageClass: MessageClass.REQUEST,
      attributes: [{ type: AttributeType.SOFTWARE, value: 'framer-test' }],
    });
    const chMsg = encodeChannelData(0x4002, Buffer.from('12345'), true); // 4 + 8 = 12 bytes
    const combined = Buffer.concat([stunMsg, chMsg]);

    // Feed 3 bytes at a time
    const received: Array<{ kind: string; data: Buffer }> = [];
    for (let i = 0; i < combined.length; i += 3) {
      received.push(...framer.push(combined.subarray(i, i + 3)));
    }
    assert.equal(received.length, 2);
    assert.equal(received[0].kind, 'stun');
    assert.deepEqual(received[0].data, stunMsg);
    assert.equal(received[1].kind, 'channel');
    assert.deepEqual(received[1].data, chMsg);
    assert.equal(framer.bufferedBytes, 0);

    // Invalid framing byte throws FramingError
    assert.throws(() => framer.push(Buffer.from([0x80, 0x00, 0x00, 0x00])), FramingError);
  });
});

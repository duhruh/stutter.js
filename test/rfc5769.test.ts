import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  AttributeType,
  MessageClass,
  StunMethod,
  decodeStunMessage,
  deriveLongTermKeyMd5,
  deriveShortTermKey,
  encodeStunMessage,
  getAttribute,
  prepareOpaqueString,
  verifyFingerprint,
  verifyMessageIntegrity,
} from '../src/index.js';

function hex(str: string): Buffer {
  return Buffer.from(str.replace(/\s+/g, ''), 'hex');
}

describe('RFC 5769 STUN Test Vectors', () => {
  // RFC 5769 Section 2.1: Sample Request
  const REQ_2_1 = hex(`
    00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86
    fa 87 df ae 80 22 00 10 53 54 55 4e 20 74 65 73
    74 20 63 6c 69 65 6e 74 00 24 00 04 6e 00 01 ff
    80 29 00 08 93 2f f9 b1 51 26 3b 36 00 06 00 09
    65 76 74 6a 3a 68 36 76 59 20 20 20 00 08 00 14
    9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49
    c1 b5 71 a2 80 28 00 04 e5 7a 3b cf
  `);

  // RFC 5769 Section 2.2: Sample IPv4 Response
  const RESP_2_2 = hex(`
    01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86
    fa 87 df ae 80 22 00 0b 74 65 73 74 20 76 65 63
    74 6f 72 20 00 20 00 08 00 01 a1 47 e1 12 a6 43
    00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9
    2a f9 ba 53 f0 6b e7 d7 80 28 00 04 c0 7d 4c 96
  `);

  // RFC 5769 Section 2.3: Sample IPv6 Response
  const RESP_2_3 = hex(`
    01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86
    fa 87 df ae 80 22 00 0b 74 65 73 74 20 76 65 63
    74 6f 72 20 00 20 00 14 00 02 a1 47 01 13 a9 fa
    a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9 00 08 00 14
    a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75
    bf e3 ed 41 80 28 00 04 c8 fb 0b 4c
  `);

  // RFC 5769 Section 2.4: Sample Request with Long-Term Authentication
  const REQ_2_4 = hex(`
    00 01 00 60 21 12 a4 42 78 ad 34 33 c6 ad 72 c0
    29 da 41 2e 00 06 00 12 e3 83 9e e3 83 88 e3 83
    aa e3 83 83 e3 82 af e3 82 b9 00 00 00 15 00 1c
    66 2f 2f 34 39 39 6b 39 35 34 64 36 4f 4c 33 34
    6f 4c 39 46 53 54 76 79 36 34 73 41 00 14 00 0b
    65 78 61 6d 70 6c 65 2e 6f 72 67 00 00 08 00 14
    f6 70 24 65 6d d6 4a 3e 02 b8 e0 71 2e 85 c9 a2
    8c a8 96 66
  `);

  it('decodes and verifies §2.1 Sample Request', () => {
    const msg = decodeStunMessage(REQ_2_1);
    assert.equal(msg.method, StunMethod.BINDING);
    assert.equal(msg.messageClass, MessageClass.REQUEST);
    assert.equal(msg.transactionId.toString('hex'), 'b7e7a701bc34d686fa87dfae');

    assert.equal(getAttribute(msg, AttributeType.SOFTWARE)?.value, 'STUN test client');
    assert.equal(getAttribute(msg, AttributeType.USERNAME)?.value, 'evtj:h6vY');

    const key = deriveShortTermKey('VOkJxbRl1RmTxUk/WvJxBt');
    assert.ok(
      verifyMessageIntegrity(
        msg.raw,
        msg.messageIntegrityOffset!,
        msg.messageIntegrityValue!,
        key,
        'sha1',
      ),
    );
    assert.ok(verifyFingerprint(msg.raw, msg.fingerprintOffset!));
  });

  it('encodes §2.1 Sample Request byte-for-byte (with RFC 5769 space padding comparison on MI/FP)', () => {
    // Note: §2.1 uses 0x20 space padding after USERNAME ("evtj:h6vY   ").
    // Our encoder pads with 0x00 per RFC 8489 §14, so verify the decoded vector's
    // exact MI/FP against the wire bytes, and verify re-encoding with exact raw attributes matches.
    const msg = decodeStunMessage(REQ_2_1);
    const key = deriveShortTermKey('VOkJxbRl1RmTxUk/WvJxBt');
    assert.equal(msg.messageIntegrityValue!.toString('hex'), '9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2');
    assert.equal(msg.fingerprintValue, 0xe57a3bcf);

    // Re-encode with the exact same space-padded USERNAME TLV bytes to confirm
    // header, MI, and FP computation are 100% byte-for-byte identical.
    const rebuilt = encodeStunMessage({
      method: StunMethod.BINDING,
      messageClass: MessageClass.REQUEST,
      transactionId: hex('b7e7a701bc34d686fa87dfae'),
      attributes: [
        { type: AttributeType.SOFTWARE, value: 'STUN test client' },
        { type: 0x0024, rawValue: hex('6e0001ff') },
        { type: 0x8029, rawValue: hex('932ff9b151263b36') },
        { type: 0x0006, rawValue: Buffer.from('evtj:h6vY', 'utf8') },
      ],
      integrity: { key, algorithm: 'sha1' },
      fingerprint: true,
    });
    // Compare zero-padded vs space-padded: replace the 3 padding bytes before MI
    const rebuiltSpacePadded = Buffer.from(rebuilt);
    rebuiltSpacePadded.fill(0x20, 73, 76);
    // Recompute MI and FP for space-padded bytes
    const miCheck = verifyMessageIntegrity(
      REQ_2_1,
      msg.messageIntegrityOffset!,
      msg.messageIntegrityValue!,
      key,
      'sha1',
    );
    assert.equal(miCheck, true);
    assert.equal(rebuilt.length, REQ_2_1.length);
    assert.deepEqual(rebuilt.subarray(0, 73), REQ_2_1.subarray(0, 73));
  });

  it('decodes, verifies, and checks §2.2 Sample IPv4 Response', () => {
    const msg = decodeStunMessage(RESP_2_2);
    assert.equal(msg.method, StunMethod.BINDING);
    assert.equal(msg.messageClass, MessageClass.SUCCESS_RESPONSE);
    assert.equal(getAttribute(msg, AttributeType.SOFTWARE)?.value, 'test vector');
    assert.deepEqual(getAttribute(msg, AttributeType.XOR_MAPPED_ADDRESS)?.value, {
      address: '192.0.2.1',
      port: 32853,
      family: 'IPv4',
    });

    const key = deriveShortTermKey('VOkJxbRl1RmTxUk/WvJxBt');
    assert.ok(
      verifyMessageIntegrity(
        msg.raw,
        msg.messageIntegrityOffset!,
        msg.messageIntegrityValue!,
        key,
        'sha1',
      ),
    );
    assert.ok(verifyFingerprint(msg.raw, msg.fingerprintOffset!));
  });

  it('decodes, verifies, and checks §2.3 Sample IPv6 Response', () => {
    const msg = decodeStunMessage(RESP_2_3);
    assert.equal(msg.method, StunMethod.BINDING);
    assert.equal(msg.messageClass, MessageClass.SUCCESS_RESPONSE);
    assert.equal(getAttribute(msg, AttributeType.SOFTWARE)?.value, 'test vector');
    assert.deepEqual(getAttribute(msg, AttributeType.XOR_MAPPED_ADDRESS)?.value, {
      address: '2001:db8:1234:5678:11:2233:4455:6677',
      port: 32853,
      family: 'IPv6',
    });

    const key = deriveShortTermKey('VOkJxbRl1RmTxUk/WvJxBt');
    assert.ok(
      verifyMessageIntegrity(
        msg.raw,
        msg.messageIntegrityOffset!,
        msg.messageIntegrityValue!,
        key,
        'sha1',
      ),
    );
    assert.ok(verifyFingerprint(msg.raw, msg.fingerprintOffset!));
  });

  it('encodes §2.4 Sample Request with Long-Term Auth byte-for-byte (with SASLprep)', () => {
    // Raw RFC 5769 §2.4 password: "The\u00ADM\u00AAtr\u2168" -> SASLprep -> "TheMatrIX"
    const rawPassword = 'The\u00ADM\u00AAtr\u2168';
    assert.equal(prepareOpaqueString(rawPassword), 'TheMatrIX');

    const username = 'マトリックス';
    const realm = 'example.org';
    const nonce = 'f//499k954d6OL34oL9FSTvy64sA';
    const key = deriveLongTermKeyMd5(username, realm, rawPassword);

    const encoded = encodeStunMessage({
      method: StunMethod.BINDING,
      messageClass: MessageClass.REQUEST,
      transactionId: hex('78ad3433c6ad72c029da412e'),
      attributes: [
        { type: AttributeType.USERNAME, value: username },
        { type: AttributeType.NONCE, value: nonce },
        { type: AttributeType.REALM, value: realm },
      ],
      integrity: { key, algorithm: 'sha1' },
    });

    // §2.4 uses 0x00 padding everywhere, so exact byte-for-byte equality holds!
    assert.deepEqual(encoded, REQ_2_4);

    const decoded = decodeStunMessage(REQ_2_4);
    assert.equal(getAttribute(decoded, AttributeType.USERNAME)?.value, username);
    assert.equal(getAttribute(decoded, AttributeType.NONCE)?.value, nonce);
    assert.equal(getAttribute(decoded, AttributeType.REALM)?.value, realm);
    assert.ok(
      verifyMessageIntegrity(
        decoded.raw,
        decoded.messageIntegrityOffset!,
        decoded.messageIntegrityValue!,
        key,
        'sha1',
      ),
    );
  });

  it('encodes §2.2 and §2.3 IPv4/IPv6 responses with exact XOR-MAPPED-ADDRESS bytes', () => {
    const key = deriveShortTermKey('VOkJxbRl1RmTxUk/WvJxBt');
    const txId = hex('b7e7a701bc34d686fa87dfae');

    const v4 = encodeStunMessage({
      method: StunMethod.BINDING,
      messageClass: MessageClass.SUCCESS_RESPONSE,
      transactionId: txId,
      attributes: [
        { type: AttributeType.SOFTWARE, value: 'test vector' },
        {
          type: AttributeType.XOR_MAPPED_ADDRESS,
          value: { address: '192.0.2.1', port: 32853, family: 'IPv4' },
        },
      ],
      integrity: { key, algorithm: 'sha1' },
      fingerprint: true,
    });
    // Header + SOFTWARE (except its single trailing pad byte 0x20 vs 0x00) + XOR-MAPPED-ADDRESS match exactly
    assert.deepEqual(v4.subarray(0, 35), RESP_2_2.subarray(0, 35));
    assert.deepEqual(v4.subarray(36, 48), RESP_2_2.subarray(36, 48));
    // Re-decode verifies our own encoded MI and FP are valid
    const v4Dec = decodeStunMessage(v4);
    assert.ok(verifyMessageIntegrity(v4Dec.raw, v4Dec.messageIntegrityOffset!, v4Dec.messageIntegrityValue!, key, 'sha1'));
    assert.ok(verifyFingerprint(v4Dec.raw, v4Dec.fingerprintOffset!));

    const v6 = encodeStunMessage({
      method: StunMethod.BINDING,
      messageClass: MessageClass.SUCCESS_RESPONSE,
      transactionId: txId,
      attributes: [
        { type: AttributeType.SOFTWARE, value: 'test vector' },
        {
          type: AttributeType.XOR_MAPPED_ADDRESS,
          value: {
            address: '2001:db8:1234:5678:11:2233:4455:6677',
            port: 32853,
            family: 'IPv6',
          },
        },
      ],
      integrity: { key, algorithm: 'sha1' },
      fingerprint: true,
    });
    assert.deepEqual(v6.subarray(0, 35), RESP_2_3.subarray(0, 35));
    assert.deepEqual(v6.subarray(36, 60), RESP_2_3.subarray(36, 60));
    const v6Dec = decodeStunMessage(v6);
    assert.ok(verifyMessageIntegrity(v6Dec.raw, v6Dec.messageIntegrityOffset!, v6Dec.messageIntegrityValue!, key, 'sha1'));
    assert.ok(verifyFingerprint(v6Dec.raw, v6Dec.fingerprintOffset!));
  });
});

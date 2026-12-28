<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logo-light.svg">
    <img alt="stutter.js" src="./docs/assets/logo-light.svg" width="220">
  </picture>
</p>

<p>
  <a href="https://duhruh.github.io/stutter.js/">Website</a> &middot;
  <a href="https://duhruh.github.io/stutter.js/docs/">Documentation</a> &middot;
  <a href="https://duhruh.github.io/stutter.js/docs/cli-and-rfc.html">CLI &amp; RFCs</a>
</p>

A **zero-dependency**, strict TypeScript, RFC-compliant **STUN** and **TURN** server and protocol library for Node.js (`>=18.0.0`).

Originally written in 2013 and rebuilt for `v1.0.0` using only Node.js built-in modules (`node:dgram`, `node:net`, `node:tls`, `node:crypto`, `node:events`). Ships with dual **ESM + CommonJS** builds and full TypeScript declarations.

## RFC Compliance Matrix

| Specification | Scope | Status |
| --- | --- | --- |
| **RFC 8489** (STUN) | Message header & bit interleaving, `XOR-MAPPED-ADDRESS` (IPv4/IPv6), `MESSAGE-INTEGRITY` (HMAC-SHA1), `MESSAGE-INTEGRITY-SHA256` (HMAC-SHA256, incl. truncation), `FINGERPRINT` (CRC-32 XOR `0x5354554E`), `USERNAME`, `REALM`, `NONCE`, `USERHASH`, `PASSWORD-ALGORITHM(S)` & `obMatJos2` bid-down protection cookie, `ERROR-CODE`, `UNKNOWN-ATTRIBUTES`, `ALTERNATE-SERVER`, `SOFTWARE`, UDP retransmission cache, TCP/TLS framing, short-term & long-term auth | Supported |
| **RFC 5389** (Legacy STUN) | Backwards-compatible MD5 + HMAC-SHA1 long-term credentials, optional `MAPPED-ADDRESS`, SASLprep | Supported |
| **RFC 8656** (TURN) | `Allocate`, `Refresh` (update & delete), `CreatePermission` (IP-only, atomic validation), `Send` / `Data` indications, `ChannelBind` (`0x4000..0x4FFF` bijection), `ChannelData` (UDP & 4-byte-padded TCP/TLS), `EVEN-PORT` (R=0 & R=1), `RESERVATION-TOKEN`, real OS UDP relay sockets, quotas (`486`), capacity errors (`508`), TCP disconnect cleanup, loopback/CIDR peer filtering (`403`) | Supported |
| **RFC 5766** (Legacy TURN) | Optional `rfc5766ChannelRange: true` (`0x4000..0x7FFE`) | Supported |
| **RFC 6156** (TURN IPv6) | `REQUESTED-ADDRESS-FAMILY` (IPv4/IPv6), `440 Address Family Not Supported`, `443 Peer Address Family Mismatch` | Supported |
| **RFC 5769** | Official STUN test vectors §2.1, §2.2, §2.3, §2.4 (byte-for-byte verified) | Verified |
| **RFC 8265 / RFC 4013** | OpaqueString / SASLprep normalization for username, realm, password | Supported |
| **draft-uberti-behave-turn-rest-00** | `createRestCredentialProvider(secret)` (`use-auth-secret` time-limited HMAC-SHA1 credentials) | Supported |

## Install

```bash
npm install @duhruh/stutter
```

## Quick Start

### STUN Server (UDP + TCP)

```ts
import { StunServer } from '@duhruh/stutter';

const stun = new StunServer({
  host: '0.0.0.0',
  port: 3478,
  fingerprint: true,
});

const addresses = await stun.listen();
console.log('STUN listening:', addresses);
```

### TURN Server (UDP + TCP + Long-Term Auth)

```ts
import { TurnServer } from '@duhruh/stutter';

const turn = new TurnServer({
  host: '0.0.0.0',
  port: 3478,
  externalIp: '203.0.113.10',
  minPort: 49152,
  maxPort: 65535,
  auth: {
    mode: 'long-term',
    realm: 'example.org',
    credentials: {
      alice: 'secret-password',
    },
  },
});

await turn.listen();
```

### TURN Server with REST API Shared Secret & TLS

```ts
import fs from 'node:fs';
import { TurnServer, createRestCredentialProvider } from '@duhruh/stutter';

const turn = new TurnServer({
  host: '0.0.0.0',
  port: 3478,
  tls: {
    port: 5349,
    cert: fs.readFileSync('cert.pem'),
    key: fs.readFileSync('key.pem'),
  },
  auth: {
    mode: 'long-term',
    realm: 'example.org',
    credentialLookup: createRestCredentialProvider(process.env.TURN_SECRET!),
  },
  deniedPeerCidrs: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'],
});

await turn.listen();
```

### Protocol Codec Only

```ts
import {
  AttributeType,
  MessageClass,
  StunMethod,
  decodeStunMessage,
  deriveShortTermKey,
  encodeStunMessage,
} from '@duhruh/stutter';

const packet = encodeStunMessage({
  method: StunMethod.BINDING,
  messageClass: MessageClass.REQUEST,
  attributes: [{ type: AttributeType.USERNAME, value: 'alice' }],
  integrity: { key: deriveShortTermKey('secret'), algorithm: 'sha256' },
  fingerprint: true,
});

const parsed = decodeStunMessage(packet);
console.log(parsed.method, parsed.messageClass, parsed.attributes);
```

### CLI

```bash
# STUN server on port 3478
npx @duhruh/stutter --mode stun --port 3478

# TURN server with static user
npx @duhruh/stutter --mode turn --port 3478 --realm example.org --user alice:secret --external-ip 203.0.113.10

# TURN server with REST shared secret and TLS
npx @duhruh/stutter --mode turn --realm example.org --auth-secret mysecret --tls-cert cert.pem --tls-key key.pem
```

## Key Configuration Options

### `StunServerOptions`
- `host` (`'0.0.0.0'`), `port` (`3478`), `udp` (`true`), `tcp` (`true`)
- `ipv6` (`false`), `ipv6Host` (`'::'`), `ipv6Port`
- `tls`: `{ cert, key, ca?, passphrase?, port?: 5349, host? }`
- `auth`: `{ mode: 'none' | 'short-term' | 'long-term', realm?, credentials?, credentialLookup?, userhashLookup?, nonceSecret?, nonceLifetime?, enablePasswordAlgorithms?, enableUserhash?, passwordAlgorithms? }`
- `software` (`'stutter.js/1.0.0'` or `false`), `fingerprint` (`false`), `includeMappedAddress` (`false`)
- `alternateServer`: `{ address, port, family }` (replies with `300 Try Alternate`)

### `TurnServerOptions`
Includes all `StunServerOptions` plus:
- `relayIp`, `relayIpv6`, `externalIp`, `externalIpv6`
- `minPort` (`49152`), `maxPort` (`65535`)
- `defaultLifetime` (`600`), `maxLifetime` (`3600`), `permissionLifetime` (`300`), `channelLifetime` (`600`), `reservationLifetime` (`30`)
- `maxAllocations` (`1000`), `maxAllocationsPerUser` (`100`)
- `rfc5766ChannelRange` (`false`, uses RFC 8656 `0x4000..0x4FFF` by default)
- `allowLoopbackPeers` (defaults to `true` when `relayIp` is loopback, `false` otherwise)
- `deniedPeerCidrs`, `peerFilter`

## Development

```bash
npm run build      # Build dual ESM (dist/esm) + CJS (dist/cjs) with .d.ts types
npm test           # Compile and run the full node:test suite
npm run typecheck  # Strict TypeScript type-checking
```

## License

MIT

#!/usr/bin/env node
import fs from 'node:fs';
import {
  StunServer,
  TurnServer,
  VERSION,
  createRestCredentialProvider,
  type AuthConfig,
  type TlsConfig,
} from './index.js';

interface CliOptions {
  mode: 'stun' | 'turn';
  host?: string;
  port?: number;
  realm?: string;
  users: Record<string, string>;
  authSecret?: string;
  authMode?: 'none' | 'short-term' | 'long-term';
  externalIp?: string;
  relayIp?: string;
  minPort?: number;
  maxPort?: number;
  tlsCert?: string;
  tlsKey?: string;
  tlsPort?: number;
  fingerprint?: boolean;
  software?: string | false;
  configPath?: string;
}

function printHelp(): void {
  console.log(`stutter.js v${VERSION} — RFC 8489 STUN & RFC 8656 TURN Server

Usage:
  stutter [options]

Options:
  --mode <stun|turn>       Server mode (default: stun)
  --host <ip>              Bind address (default: 0.0.0.0)
  --port <num>             UDP/TCP listen port (default: 3478)
  --realm <str>            Long-term auth realm (default: stutter.js)
  --user <user:pass>       Static user credential (repeatable)
  --auth-secret <secret>   TURN REST API shared secret (use-auth-secret)
  --auth <mode>            Auth mode: none | short-term | long-term
  --relay-ip <ip>          Local IPv4 bind address for TURN relay sockets
  --external-ip <ip>       Advertised public IPv4 address for TURN relays
  --min-port <num>         Min TURN relay port (default: 49152)
  --max-port <num>         Max TURN relay port (default: 65535)
  --tls-cert <path>        TLS certificate file (PEM)
  --tls-key <path>         TLS private key file (PEM)
  --tls-port <num>         TLS listen port (default: 5349)
  --fingerprint            Include FINGERPRINT attribute in responses
  --no-software            Omit SOFTWARE attribute from responses
  --config <path>          Load options from a JSON file
  -v, --version            Show version
  -h, --help               Show this help message
`);
}

function parseArgs(argv: string[]): CliOptions {
  const opts: CliOptions = { mode: 'stun', users: {} };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for ${arg}`);
      }
      return argv[++i];
    };

    switch (arg) {
      case '-h':
      case '--help':
        printHelp();
        process.exit(0);
      case '-v':
      case '--version':
        console.log(VERSION);
        process.exit(0);
      case '--mode': {
        const val = next();
        if (val !== 'stun' && val !== 'turn') {
          throw new Error(`Invalid mode "${val}" (expected "stun" or "turn")`);
        }
        opts.mode = val;
        break;
      }
      case '--host':
        opts.host = next();
        break;
      case '--port':
        opts.port = Number(next());
        break;
      case '--realm':
        opts.realm = next();
        break;
      case '--user': {
        const pair = next();
        const sep = pair.indexOf(':');
        if (sep <= 0) {
          throw new Error(`Invalid --user value "${pair}" (expected user:pass)`);
        }
        opts.users[pair.slice(0, sep)] = pair.slice(sep + 1);
        break;
      }
      case '--auth-secret':
        opts.authSecret = next();
        break;
      case '--auth': {
        const val = next();
        if (val !== 'none' && val !== 'short-term' && val !== 'long-term') {
          throw new Error(`Invalid --auth mode "${val}"`);
        }
        opts.authMode = val;
        break;
      }
      case '--relay-ip':
        opts.relayIp = next();
        break;
      case '--external-ip':
        opts.externalIp = next();
        break;
      case '--min-port':
        opts.minPort = Number(next());
        break;
      case '--max-port':
        opts.maxPort = Number(next());
        break;
      case '--tls-cert':
        opts.tlsCert = next();
        break;
      case '--tls-key':
        opts.tlsKey = next();
        break;
      case '--tls-port':
        opts.tlsPort = Number(next());
        break;
      case '--fingerprint':
        opts.fingerprint = true;
        break;
      case '--no-software':
        opts.software = false;
        break;
      case '--config':
        opts.configPath = next();
        break;
      default:
        throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

function loadConfigFile(filePath: string): Partial<CliOptions> {
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Record<string, unknown>;
  const result: Partial<CliOptions> = {};
  if (raw.mode === 'stun' || raw.mode === 'turn') result.mode = raw.mode;
  if (typeof raw.host === 'string') result.host = raw.host;
  if (typeof raw.port === 'number') result.port = raw.port;
  if (typeof raw.realm === 'string') result.realm = raw.realm;
  if (raw.users && typeof raw.users === 'object') {
    result.users = raw.users as Record<string, string>;
  }
  if (typeof raw.authSecret === 'string') result.authSecret = raw.authSecret;
  if (raw.authMode === 'none' || raw.authMode === 'short-term' || raw.authMode === 'long-term') {
    result.authMode = raw.authMode;
  }
  if (typeof raw.relayIp === 'string') result.relayIp = raw.relayIp;
  if (typeof raw.externalIp === 'string') result.externalIp = raw.externalIp;
  if (typeof raw.minPort === 'number') result.minPort = raw.minPort;
  if (typeof raw.maxPort === 'number') result.maxPort = raw.maxPort;
  if (typeof raw.tlsCert === 'string') result.tlsCert = raw.tlsCert;
  if (typeof raw.tlsKey === 'string') result.tlsKey = raw.tlsKey;
  if (typeof raw.tlsPort === 'number') result.tlsPort = raw.tlsPort;
  if (typeof raw.fingerprint === 'boolean') result.fingerprint = raw.fingerprint;
  if (raw.software === false || typeof raw.software === 'string') result.software = raw.software;
  return result;
}

async function main(): Promise<void> {
  const cli = parseArgs(process.argv.slice(2));
  const fileOpts = cli.configPath ? loadConfigFile(cli.configPath) : {};

  const mode = cli.mode ?? fileOpts.mode ?? 'stun';
  const host = cli.host ?? fileOpts.host;
  const port = cli.port ?? fileOpts.port;
  const realm = cli.realm ?? fileOpts.realm ?? 'stutter.js';
  const users = { ...(fileOpts.users ?? {}), ...cli.users };
  const authSecret = cli.authSecret ?? fileOpts.authSecret;
  const fingerprint = cli.fingerprint ?? fileOpts.fingerprint ?? false;
  const software = cli.software ?? fileOpts.software;

  const tlsCert = cli.tlsCert ?? fileOpts.tlsCert;
  const tlsKey = cli.tlsKey ?? fileOpts.tlsKey;
  const tlsPort = cli.tlsPort ?? fileOpts.tlsPort;
  let tls: TlsConfig | undefined;
  if (tlsCert || tlsKey) {
    if (!tlsCert || !tlsKey) {
      throw new Error('Both --tls-cert and --tls-key must be provided together');
    }
    tls = {
      cert: fs.readFileSync(tlsCert),
      key: fs.readFileSync(tlsKey),
      port: tlsPort,
    };
  }

  let auth: AuthConfig;
  const hasUsers = Object.keys(users).length > 0;
  const resolvedAuthMode =
    cli.authMode ??
    fileOpts.authMode ??
    (mode === 'turn' ? 'long-term' : authSecret || hasUsers ? 'long-term' : 'none');

  if (resolvedAuthMode === 'none') {
    auth = { mode: 'none' };
  } else {
    auth = {
      mode: resolvedAuthMode,
      realm: resolvedAuthMode === 'long-term' ? realm : undefined,
      credentials: hasUsers ? users : undefined,
      credentialLookup: authSecret ? createRestCredentialProvider(authSecret) : undefined,
    };
  }

  const server =
    mode === 'turn'
      ? new TurnServer({
          host,
          port,
          tls,
          auth,
          relayIp: cli.relayIp ?? fileOpts.relayIp,
          externalIp: cli.externalIp ?? fileOpts.externalIp,
          minPort: cli.minPort ?? fileOpts.minPort,
          maxPort: cli.maxPort ?? fileOpts.maxPort,
          fingerprint,
          software,
        })
      : new StunServer({
          host,
          port,
          tls,
          auth,
          fingerprint,
          software,
        });

  server.on('error', (err) => {
    console.error(`[stutter] error: ${err.message}`);
  });

  const info = await server.listen();
  console.log(`[stutter] v${VERSION} ${mode.toUpperCase()} server listening:`, info);

  const shutdown = async (signal: string) => {
    console.log(`\n[stutter] received ${signal}, shutting down...`);
    await server.close();
    process.exit(0);
  };
  process.once('SIGINT', () => void shutdown('SIGINT'));
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error(`[stutter] fatal: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});

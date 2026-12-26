import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Self-signed RSA-2048 certificate & key for localhost / 127.0.0.1
 * valid from 2026-12-26 through 2036-12-23.
 */
export function loadTestTlsFixtures(): { cert: Buffer; key: Buffer } {
  // Handle running compiled files from dist-test/test/fixtures/
  const candidates = [
    __dirname,
    path.resolve(__dirname, '../../../test/fixtures'),
  ];
  for (const dir of candidates) {
    const certPath = path.join(dir, 'cert.pem');
    const keyPath = path.join(dir, 'key.pem');
    if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
      return {
        cert: fs.readFileSync(certPath),
        key: fs.readFileSync(keyPath),
      };
    }
  }
  throw new Error('Could not locate test TLS fixtures (cert.pem / key.pem)');
}

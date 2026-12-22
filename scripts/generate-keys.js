import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';

const privateKeyPath = path.resolve(process.env.JWT_PRIVATE_KEY_PATH || './keys/private.pem');
const publicKeyPath = path.resolve(process.env.JWT_PUBLIC_KEY_PATH || './keys/public.pem');

function writeKey(filePath, contents, mode) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(filePath, contents, { encoding: 'utf8', mode });
  try {
    fs.chmodSync(filePath, mode);
  } catch {
    void 0;
  }
}

if (fs.existsSync(privateKeyPath)) {
  if (!fs.existsSync(publicKeyPath)) {
    const publicKey = createPublicKey(fs.readFileSync(privateKeyPath, 'utf8')).export({
      type: 'spki',
      format: 'pem',
    });
    writeKey(publicKeyPath, publicKey, 0o644);
    console.log('Generated the missing public key from the existing private key.');
  } else {
    console.log('JWT RSA key pair already exists; keeping existing keys.');
  }
} else {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  writeKey(privateKeyPath, privateKey, 0o600);
  writeKey(publicKeyPath, publicKey, 0o644);
  console.log('Generated a new 2048-bit RSA key pair for RS256 JWT signing.');
}

import { describe, it, expect } from 'vitest'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import pkg from '../package.json'

const ROOT = fileURLToPath(new URL('..', import.meta.url))

/** Export names of 0.8.0 (693f65f), read from its built output: runtime values and every exported name. */
const V080: Record<string, { runtime: string[]; types: string[] }> = {
  '.': {
    runtime: [
      'BLOB_VERSION', 'BlobParseError', 'DEFAULT_RP_ID', 'DEFAULT_RP_NAME', 'DELETION_EVENT_KIND',
      'DecryptionError', 'EncryptionError', 'KEYTR_EVENT_KIND', 'KEYTR_GATEWAYS', 'KEYTR_KIH_VERSION',
      'KEYTR_VERSION', 'KIH_KEY_SIZE', 'KIH_MODE_BYTE', 'KIH_USER_ID_SIZE', 'KeytrError',
      'KihRegistrationDisabledError', 'PRF_USER_ID_SIZE', 'PrfNotSupportedError', 'RelayError',
      'WebAuthnError', 'addBackupGateway', 'authenticatePasskey', 'buildAad', 'buildKeytrDeletionEvent',
      'buildKeytrEvent', 'checkCapabilities', 'checkPrfSupport', 'decodeNpub', 'decodeNsec', 'decryptNsec',
      'deriveKey', 'deserializeBlob', 'detectMode', 'discover', 'discoverPasskey', 'encodeNpub',
      'encodeNsec', 'encryptNsec', 'ensureBrowser', 'extractKey', 'extractPrfOutput',
      'fetchKeytrEventByDTag', 'fetchKeytrEvents', 'generateNsec', 'isPrfEnabled', 'kihAuthenticatePasskey',
      'kihStrategy', 'loginWithKeytr', 'migrateFromKih', 'nsecToHexPubkey', 'nsecToNpub', 'nsecToPublicKey',
      'parseBackupFlags', 'parseKeytrEvent', 'prfAuthenticationExtension', 'prfRegistrationExtension',
      'prfStrategy', 'publishKeytrEvent', 'registerPasskey', 'serializeBlob', 'setup', 'setupKeytr',
      'signalAllAcceptedCredentialIds', 'signalCurrentUserDetails', 'signalUnknownCredential',
    ],
    types: [
      'AuthenticateOptions', 'BLOB_VERSION', 'BlobParseError', 'DEFAULT_RP_ID', 'DEFAULT_RP_NAME',
      'DELETION_EVENT_KIND', 'DecryptOptions', 'DecryptionError', 'DeletionEventTemplate',
      'DiscoverLoginResult', 'DiscoverOptions', 'DiscoverResult', 'EncryptOptions', 'EncryptedNsecBlob',
      'EncryptionError', 'KEYTR_EVENT_KIND', 'KEYTR_GATEWAYS', 'KEYTR_KIH_VERSION', 'KEYTR_VERSION',
      'KIH_KEY_SIZE', 'KIH_MODE_BYTE', 'KIH_USER_ID_SIZE', 'KeyStrategy', 'KeytrBundle', 'KeytrCredential',
      'KeytrError', 'KeytrEventTemplate', 'KeytrMode', 'KihRegistrationDisabledError', 'MigrateOptions',
      'MigrateResult', 'PRF_USER_ID_SIZE', 'ParsedKeytrEvent', 'PrfNotSupportedError', 'PrfSupportInfo',
      'RegisterOptions', 'RegisterResult', 'RelayError', 'RelayOptions', 'SetupOptions', 'SetupResult',
      'WebAuthnCapabilities', 'WebAuthnError', 'addBackupGateway', 'authenticatePasskey', 'buildAad',
      'buildKeytrDeletionEvent', 'buildKeytrEvent', 'checkCapabilities', 'checkPrfSupport', 'decodeNpub',
      'decodeNsec', 'decryptNsec', 'deriveKey', 'deserializeBlob', 'detectMode', 'discover',
      'discoverPasskey', 'encodeNpub', 'encodeNsec', 'encryptNsec', 'ensureBrowser', 'extractKey',
      'extractPrfOutput', 'fetchKeytrEventByDTag', 'fetchKeytrEvents', 'generateNsec', 'isPrfEnabled',
      'kihAuthenticatePasskey', 'kihStrategy', 'loginWithKeytr', 'migrateFromKih', 'nsecToHexPubkey',
      'nsecToNpub', 'nsecToPublicKey', 'parseBackupFlags', 'parseKeytrEvent', 'prfAuthenticationExtension',
      'prfRegistrationExtension', 'prfStrategy', 'publishKeytrEvent', 'registerPasskey', 'serializeBlob',
      'setup', 'setupKeytr', 'signalAllAcceptedCredentialIds', 'signalCurrentUserDetails',
      'signalUnknownCredential',
    ],
  },
  './crypto': {
    runtime: [
      'buildAad', 'decryptNsec', 'deriveKey', 'deserializeBlob', 'encryptNsec', 'serializeBlob',
    ],
    types: [
      'buildAad', 'decryptNsec', 'deriveKey', 'deserializeBlob', 'encryptNsec', 'serializeBlob',
    ],
  },
  './webauthn': {
    runtime: [
      'authenticatePasskey', 'checkCapabilities', 'checkPrfSupport', 'detectMode', 'discoverPasskey',
      'ensureBrowser', 'extractKey', 'extractPrfOutput', 'isPrfEnabled', 'kihAuthenticatePasskey',
      'parseBackupFlags', 'prfAuthenticationExtension', 'prfRegistrationExtension', 'registerPasskey',
      'signalAllAcceptedCredentialIds', 'signalCurrentUserDetails', 'signalUnknownCredential',
    ],
    types: [
      'authenticatePasskey', 'checkCapabilities', 'checkPrfSupport', 'detectMode', 'discoverPasskey',
      'ensureBrowser', 'extractKey', 'extractPrfOutput', 'isPrfEnabled', 'kihAuthenticatePasskey',
      'parseBackupFlags', 'prfAuthenticationExtension', 'prfRegistrationExtension', 'registerPasskey',
      'signalAllAcceptedCredentialIds', 'signalCurrentUserDetails', 'signalUnknownCredential',
    ],
  },
  './nostr': {
    runtime: [
      'buildKeytrDeletionEvent', 'buildKeytrEvent', 'decodeNpub', 'decodeNsec', 'encodeNpub', 'encodeNsec',
      'fetchKeytrEventByDTag', 'fetchKeytrEvents', 'generateNsec', 'nsecToHexPubkey', 'nsecToNpub',
      'nsecToPublicKey', 'nsecToPublicKeyHex', 'parseKeytrEvent', 'publishKeytrEvent',
    ],
    types: [
      'DeletionEventTemplate', 'ParsedKeytrEvent', 'RelayOptions', 'buildKeytrDeletionEvent',
      'buildKeytrEvent', 'decodeNpub', 'decodeNsec', 'encodeNpub', 'encodeNsec', 'fetchKeytrEventByDTag',
      'fetchKeytrEvents', 'generateNsec', 'nsecToHexPubkey', 'nsecToNpub', 'nsecToPublicKey',
      'nsecToPublicKeyHex', 'parseKeytrEvent', 'publishKeytrEvent',
    ],
  },
}

/** Everything #38 added, plus updateStoredVault and RawNumber: only here. */
const EXPERIMENTAL = {
  runtime: [
    'MAX_PAYLOAD_BYTES', 'NPK_STORE_PRF_INPUT', 'PAYLOAD_EVENT_KIND', 'PAYLOAD_VERSION', 'PasskeyModeError',
    'RawNumber', 'buildPayloadEvent', 'classifyHandle', 'decryptPayload', 'decryptStoredSecret',
    'discoverPayload', 'discoverStored', 'encryptPayload', 'npkSecretKeys', 'parsePayloadEvent',
    'payloadDTag', 'setupPayload', 'setupStored', 'unlockPayload', 'updateStoredVault', 'verifyPayloadEvent',
  ],
  types: [
    'DecryptPayloadOptions', 'EncryptPayloadOptions', 'HandleClassification', 'MAX_PAYLOAD_BYTES',
    'NPK_STORE_PRF_INPUT', 'NpkAccount', 'NpkSecret', 'NpkSecretKey', 'NpkSeed', 'NpkVault',
    'PAYLOAD_EVENT_KIND', 'PAYLOAD_VERSION', 'PasskeyModeError', 'PayloadContext', 'PayloadType',
    'RawNumber', 'StoredLoginResult', 'buildPayloadEvent', 'classifyHandle', 'decryptPayload',
    'decryptStoredSecret', 'discoverPayload', 'discoverStored', 'encryptPayload', 'npkSecretKeys',
    'parsePayloadEvent', 'payloadDTag', 'setupPayload', 'setupStored', 'unlockPayload', 'updateStoredVault',
    'verifyPayloadEvent',
  ],
}

const LOAD: Record<string, () => Promise<object>> = {
  '.': () => import('../src/index.js'),
  './crypto': () => import('../src/crypto/index.js'),
  './webauthn': () => import('../src/webauthn/index.js'),
  './nostr': () => import('../src/nostr/index.js'),
  './experimental': () => import('../src/experimental.js'),
}

const ENTRIES = Object.entries(pkg.exports as Record<string, { types: string; import: string }>)
const source = (dist: string) => path.join(ROOT, dist.replace(/^\.\/dist\//, 'src/').replace(/(\.d)?\.ts$|\.js$/, '.ts'))

const program = ts.createProgram(ENTRIES.map(([, e]) => source(e.import)), {
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  target: ts.ScriptTarget.ES2022,
  lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
  skipLibCheck: true,
  noEmit: true,
})
const checker = program.getTypeChecker()
function exportedNames(file: string): string[] {
  const module = checker.getSymbolAtLocation(program.getSourceFile(file)!)!
  return checker.getExportsOfModule(module).map(s => s.getName()).sort()
}

describe('export surface', () => {
  it('has the 0.8.0 entry points plus ./experimental', () => {
    expect(ENTRIES.map(([name]) => name)).toEqual(['.', './crypto', './webauthn', './nostr', './experimental'])
    expect(pkg.exports['./experimental']).toEqual({ types: './dist/experimental.d.ts', import: './dist/experimental.js' })
  })

  for (const [name, entry] of ENTRIES.filter(([name]) => name !== './experimental')) {
    it(`${name} exports exactly what 0.8.0 exported`, async () => {
      expect(Object.keys(await LOAD[name]()).sort()).toEqual(V080[name].runtime)
      expect(exportedNames(source(entry.import))).toEqual(V080[name].types)
    })
  }

  it('./experimental exports the typed recovery and stored-key APIs', async () => {
    expect(Object.keys(await LOAD['./experimental']()).sort()).toEqual(EXPERIMENTAL.runtime)
    expect(exportedNames(source(pkg.exports['./experimental'].import))).toEqual(EXPERIMENTAL.types)
  })
}, 60_000)

export const VERSION = '1.0.0';

// Servers
export { StunServer, createStunServer, type StunServerOptions } from './server/stun-server.js';
export { TurnServer, createTurnServer, type TurnServerOptions } from './server/turn-server.js';
export {
  TransportManager,
  makeFiveTupleKey,
  type BoundAddressInfo,
  type ClientContext,
  type TlsConfig,
  type TransportProtocolName,
} from './server/transport.js';
export { TransactionCache, type TransactionCacheOptions } from './server/transaction-cache.js';

// Authentication
export {
  Authenticator,
  createRestCredentialProvider,
  type AuthConfig,
  type AuthMode,
  type AuthResult,
  type CredentialLookupFn,
  type RestCredentialProviderOptions,
  type UserhashLookupFn,
} from './auth/authenticator.js';

// TURN internals (exposed for advanced inspection/embedding)
export { Allocation, type AllocationOptions } from './turn/allocation.js';
export { AllocationManager, type AllocationManagerOptions } from './turn/allocation-manager.js';
export {
  PortAllocator,
  InsufficientCapacityError,
  type AllocatedRelaySocket,
  type PortAllocatorOptions,
} from './turn/port-allocator.js';

// Protocol constants & types
export {
  STUN_MAGIC_COOKIE,
  STUN_HEADER_LENGTH,
  TRANSACTION_ID_LENGTH,
  FINGERPRINT_XOR,
  CHANNEL_DATA_HEADER_LENGTH,
  CHANNEL_NUMBER_MIN,
  CHANNEL_NUMBER_MAX,
  CHANNEL_NUMBER_MAX_RFC5766,
  NONCE_COOKIE,
  DEFAULT_STUN_PORT,
  DEFAULT_STUNS_PORT,
  DEFAULT_ALLOCATION_LIFETIME,
  DEFAULT_MAX_ALLOCATION_LIFETIME,
  DEFAULT_PERMISSION_LIFETIME,
  DEFAULT_CHANNEL_LIFETIME,
  DEFAULT_RESERVATION_LIFETIME,
  DEFAULT_NONCE_LIFETIME,
  DEFAULT_TRANSACTION_CACHE_TTL_MS,
  DEFAULT_MAX_STUN_MESSAGE_SIZE,
  DEFAULT_SOFTWARE,
  MessageClass,
  StunMethod,
  AttributeType,
  AddressFamily,
  TransportProtocol,
  PasswordAlgorithmId,
  SecurityFeature,
  StunErrorCode,
  ERROR_REASON_PHRASES,
  StunProtocolError,
  encodeMessageType,
  decodeMessageType,
  isComprehensionRequired,
} from './protocol/constants.js';

// Address utilities
export {
  normalizeIp,
  ipv4ToBuffer,
  bufferToIpv4,
  ipv6ToBuffer,
  bufferToIpv6,
  ipToBuffer,
  familyToCode,
  codeToFamily,
  encodeAddress,
  decodeAddress,
  encodeXorAddress,
  decodeXorAddress,
  isLoopbackIp,
  ipMatchesCidr,
  formatTransportAddress,
  type IpFamily,
  type TransportAddress,
} from './protocol/address.js';

// Stringprep / OpaqueString
export { prepareOpaqueString, type PrepareOpaqueStringOptions } from './protocol/stringprep.js';

// Crypto & Nonces
export {
  crc32,
  computeFingerprint,
  verifyFingerprint,
  deriveShortTermKey,
  deriveLongTermKeyMd5,
  deriveLongTermKeySha256,
  computeUserhash,
  computeMessageIntegrity,
  verifyMessageIntegrity,
  encodeSecurityFeatures,
  decodeSecurityFeatures,
  parseNonceSecurityFeatures,
  NonceManager,
  type IntegrityAlgorithm,
  type NonceManagerOptions,
  type NonceValidationResult,
} from './protocol/crypto.js';

// Attributes
export {
  encodeTlv,
  encodeAttribute,
  decodeAttributes,
  type PasswordAlgorithmEntry,
  type KnownStunAttribute,
  type UnknownStunAttribute,
  type StunAttribute,
  type DecodedAttributeEntry,
  type DecodeAttributesResult,
} from './protocol/attributes.js';

// Messages
export {
  createTransactionId,
  isStunMessage,
  decodeStunMessage,
  encodeStunMessage,
  getAttribute,
  getAttributes,
  buildSuccessResponse,
  buildErrorResponse,
  type StunMessage,
  type IntegritySpec,
  type EncodeStunMessageOptions,
} from './protocol/message.js';

// ChannelData & stream framing
export {
  isChannelData,
  isValidChannelNumber,
  encodeChannelData,
  decodeChannelData,
  type ChannelDataMessage,
} from './protocol/channel-data.js';
export {
  StreamFramer,
  FramingError,
  type FramedPacket,
  type StreamFramerOptions,
} from './protocol/framer.js';

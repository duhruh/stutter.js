import { StunProtocolError } from './constants.js';

/**
 * Non-ASCII space characters (Unicode Zs category, RFC 3454 Table C.1.2 / RFC 8265 §4.2)
 * mapped to ASCII space (U+0020).
 */
const NON_ASCII_SPACES = /[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/g;

/**
 * Characters commonly mapped to nothing (RFC 3454 Table B.1 / RFC 4013 §2.1).
 * Includes soft hyphen (U+00AD), combining grapheme joiner (U+034F),
 * Mongolian free variation selectors/todo soft hyphen, zero-width format chars,
 * variation selectors (U+FE00..U+FE0F), and BOM (U+FEFF).
 */
const MAPPED_TO_NOTHING = /[\u00AD\u034F\u1806\u180B-\u180D\u200B-\u200D\u2060\uFE00-\uFE0F\uFEFF]/g;

/**
 * Control characters prohibited by RFC 3454 Tables C.2.1 and C.2.2 and RFC 8265 §4.2.
 */
const CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F]/;

/**
 * Lone UTF-16 surrogate code units.
 */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

export interface PrepareOpaqueStringOptions {
  /** Allow an empty result string (default: false per RFC 8265 §4.2). */
  allowEmpty?: boolean;
}

/**
 * Prepares a username, password, or realm according to the OpaqueString profile
 * (RFC 8265 §4.2) / SASLprep (RFC 4013) used by STUN (RFC 8489 §9.2 & RFC 5389 §10.2).
 */
export function prepareOpaqueString(
  input: string,
  options: PrepareOpaqueStringOptions = {},
): string {
  if (typeof input !== 'string') {
    throw new StunProtocolError('OpaqueString input must be a string');
  }
  if (LONE_SURROGATE.test(input)) {
    throw new StunProtocolError('OpaqueString contains a lone surrogate');
  }

  let prepared = input.replace(NON_ASCII_SPACES, ' ');
  prepared = prepared.replace(MAPPED_TO_NOTHING, '');
  prepared = prepared.normalize('NFKC');

  if (CONTROL_CHARS.test(prepared)) {
    throw new StunProtocolError('OpaqueString contains prohibited control characters');
  }
  if (!options.allowEmpty && prepared.length === 0) {
    throw new StunProtocolError('OpaqueString must not be empty');
  }

  return prepared;
}

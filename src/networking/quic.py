"""
Passive QUIC v1 (RFC 9000 / 9001) and QUIC v2 (RFC 9369) Initial packet
decryption and TLS ClientHello SNI extraction.

QUIC Initial packets are protected with keys derived solely from the public
Destination Connection ID (DCID) and a version-specific fixed salt, allowing
passive inspection of the ClientHello SNI without MITM or certificates.
"""

from __future__ import annotations

import hashlib
import hmac

# Try PyCryptodome first, then cryptography; degrade gracefully if unavailable.
_CRYPTO_BACKEND: str | None = None
try:
    from Crypto.Cipher import AES as _PyCryptoAES  # type: ignore[import-untyped]
    _CRYPTO_BACKEND = 'pycryptodome'
except ImportError:
    _PyCryptoAES = None
    try:
        from cryptography.hazmat.primitives.ciphers import (  # type: ignore[import-untyped]
            Cipher as _CryptoCipher,
            algorithms as _CryptoAlgorithms,
            modes as _CryptoModes,
        )
        from cryptography.hazmat.primitives.ciphers.aead import (  # type: ignore[import-untyped]
            AESGCM as _CryptoAESGCM,
        )
        _CRYPTO_BACKEND = 'cryptography'
    except ImportError:
        _CryptoCipher = None
        _CryptoAlgorithms = None
        _CryptoModes = None
        _CryptoAESGCM = None


# Version-specific parameters:
#   version -> (initial_salt, initial_pkt_type_bits, key_label, iv_label, hp_label)
_QUIC_VERSIONS: dict[int, tuple[bytes, int, bytes, bytes, bytes]] = {
    0x00000001: (  # QUIC v1 (RFC 9001)
        bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a'),
        0,
        b'quic key',
        b'quic iv',
        b'quic hp',
    ),
    0x6b3343cf: (  # QUIC v2 (RFC 9369)
        bytes.fromhex('0dede3def700a6db819381be6e269dcbf9bd2ed9'),
        1,
        b'quicv2 key',
        b'quicv2 iv',
        b'quicv2 hp',
    ),
}


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b'\x00' * hashlib.sha256().digest_size
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    full_label = b'tls13 ' + label
    hkdf_label = (
        length.to_bytes(2, 'big')
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    out = b''
    prev = b''
    counter = 1
    while len(out) < length:
        prev = hmac.new(secret, prev + hkdf_label + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return out[:length]


def _aes_ecb_encrypt(key: bytes, block: bytes) -> bytes | None:
    if _CRYPTO_BACKEND == 'pycryptodome':
        cipher = _PyCryptoAES.new(key, _PyCryptoAES.MODE_ECB)
        return cipher.encrypt(block)
    if _CRYPTO_BACKEND == 'cryptography':
        encryptor = _CryptoCipher(_CryptoAlgorithms.AES(key), _CryptoModes.ECB()).encryptor()
        return encryptor.update(block) + encryptor.finalize()
    return None


def _aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes | None:
    if _CRYPTO_BACKEND == 'pycryptodome':
        cipher = _PyCryptoAES.new(key, _PyCryptoAES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ciphertext, tag)
    if _CRYPTO_BACKEND == 'cryptography':
        aesgcm = _CryptoAESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext + tag, aad)
    return None


def _read_varint(data: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(data):
        return None
    first = data[pos]
    prefix = first >> 6
    length = 1 << prefix
    if pos + length > len(data):
        return None
    value = first & 0x3F
    for b in data[pos + 1:pos + length]:
        value = (value << 8) | b
    return value, pos + length


def decrypt_quic_initial(data: bytes) -> tuple[bytes, list[tuple[int, bytes]]] | None:
    """
    Decrypt a client QUIC v1/v2 Initial packet and return (dcid, crypto_segments)
    where crypto_segments is a list of (offset, bytes) tuples from CRYPTO frames.
    Returns None if the packet is not a valid decryptable QUIC Initial packet
    or if no AES backend is installed.
    """
    if _CRYPTO_BACKEND is None or len(data) < 32:
        return None

    first = data[0]
    # Long header bit (0x80) and fixed bit (0x40) must both be set
    if (first & 0xC0) != 0xC0:
        return None

    version = int.from_bytes(data[1:5], 'big')
    params = _QUIC_VERSIONS.get(version)
    if params is None:
        return None
    salt, initial_type, key_label, iv_label, hp_label = params

    # Verify Initial packet type bits
    if ((first & 0x30) >> 4) != initial_type:
        return None

    pos = 5
    dcid_len = data[pos]
    pos += 1
    if dcid_len == 0 or dcid_len > 20 or pos + dcid_len > len(data):
        return None
    dcid = data[pos:pos + dcid_len]
    pos += dcid_len

    if pos >= len(data):
        return None
    scid_len = data[pos]
    pos += 1
    if scid_len > 20 or pos + scid_len > len(data):
        return None
    pos += scid_len

    # Token length + token
    tok_res = _read_varint(data, pos)
    if tok_res is None:
        return None
    token_len, pos = tok_res
    if pos + token_len > len(data):
        return None
    pos += token_len

    # Payload length (includes Packet Number + ciphertext + 16-byte AEAD tag)
    len_res = _read_varint(data, pos)
    if len_res is None:
        return None
    payload_len, pn_offset = len_res

    if payload_len < 17 or pn_offset + payload_len > len(data):
        return None
    # Header protection sample is taken at pn_offset + 4 for 16 bytes
    if pn_offset + 20 > len(data):
        return None

    # Derive client Initial secrets
    initial_secret = _hkdf_extract(salt, dcid)
    client_initial_secret = _hkdf_expand_label(initial_secret, b'client in', b'', 32)
    key = _hkdf_expand_label(client_initial_secret, key_label, b'', 16)
    iv = _hkdf_expand_label(client_initial_secret, iv_label, b'', 12)
    hp = _hkdf_expand_label(client_initial_secret, hp_label, b'', 16)

    # Remove header protection
    sample = data[pn_offset + 4:pn_offset + 20]
    mask = _aes_ecb_encrypt(hp, sample)
    if mask is None:
        return None

    unmasked_first = first ^ (mask[0] & 0x0F)
    pn_len = (unmasked_first & 0x03) + 1
    if pn_len >= payload_len or pn_offset + pn_len > len(data):
        return None

    pn_bytes = bytes(data[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
    pn = int.from_bytes(pn_bytes, 'big')

    aad = bytes([unmasked_first]) + data[1:pn_offset] + pn_bytes

    # Compute 12-byte GCM nonce by XORing packet number (right-aligned) into IV
    nonce_bytes = bytearray(iv)
    pn_full = pn.to_bytes(12, 'big')
    for i in range(12):
        nonce_bytes[i] ^= pn_full[i]
    nonce = bytes(nonce_bytes)

    enc_payload = data[pn_offset + pn_len:pn_offset + payload_len]
    if len(enc_payload) < 16:
        return None
    ciphertext, tag = enc_payload[:-16], enc_payload[-16:]

    try:
        plaintext = _aes_gcm_decrypt(key, nonce, ciphertext, tag, aad)
    except Exception:
        return None
    if plaintext is None:
        return None

    # Parse QUIC frames looking for CRYPTO (0x06)
    crypto_segments: list[tuple[int, bytes]] = []
    fpos = 0
    end = len(plaintext)
    while fpos < end:
        ftype_res = _read_varint(plaintext, fpos)
        if ftype_res is None:
            break
        ftype, fpos = ftype_res
        if ftype == 0x00 or ftype == 0x01:  # PADDING / PING
            continue
        if ftype == 0x06:  # CRYPTO
            off_res = _read_varint(plaintext, fpos)
            if off_res is None:
                break
            offset, fpos = off_res
            flen_res = _read_varint(plaintext, fpos)
            if flen_res is None:
                break
            length, fpos = flen_res
            if fpos + length > end:
                break
            crypto_segments.append((offset, plaintext[fpos:fpos + length]))
            fpos += length
        else:
            # Stop on unexpected frame types (e.g. ACK/CONNECTION_CLOSE) we don't need to parse
            break

    if not crypto_segments:
        return None
    return dcid, crypto_segments


def reassemble_crypto(segments: dict[int, bytes]) -> bytes:
    """Assemble contiguous CRYPTO stream bytes starting from offset 0."""
    if 0 not in segments:
        return b''
    out = bytearray()
    cursor = 0
    # Iteratively advance across overlapping or contiguous segments
    while True:
        best_end = cursor
        best_chunk = b''
        best_start = cursor
        for offset, chunk in segments.items():
            seg_end = offset + len(chunk)
            if offset <= cursor < seg_end and seg_end > best_end:
                best_start = offset
                best_end = seg_end
                best_chunk = chunk
        if best_end == cursor:
            break
        out.extend(best_chunk[cursor - best_start:])
        cursor = best_end
    return bytes(out)


def extract_sni_from_handshake(handshake: bytes) -> str | None:
    """
    Extract the SNI hostname from a raw TLS ClientHello handshake message
    (starting with handshake type 0x01, WITHOUT a 5-byte TLS record header).
    """
    try:
        if len(handshake) < 38 or handshake[0] != 0x01:
            return None
        hs_len = int.from_bytes(handshake[1:4], 'big')
        pos = 4
        hs_end = min(pos + hs_len, len(handshake))

        # legacy_version (2) + random (32)
        pos += 2 + 32
        if pos >= hs_end:
            return None

        # legacy_session_id
        sid_len = handshake[pos]
        pos += 1 + sid_len
        if pos + 2 > hs_end:
            return None

        # cipher_suites
        cs_len = int.from_bytes(handshake[pos:pos + 2], 'big')
        pos += 2 + cs_len
        if pos >= hs_end:
            return None

        # legacy_compression_methods
        comp_len = handshake[pos]
        pos += 1 + comp_len
        if pos + 2 > hs_end:
            return None

        # extensions
        ext_len = int.from_bytes(handshake[pos:pos + 2], 'big')
        pos += 2
        ext_end = min(pos + ext_len, hs_end)

        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(handshake[pos:pos + 2], 'big')
            ext_size = int.from_bytes(handshake[pos + 2:pos + 4], 'big')
            pos += 4
            if pos + ext_size > ext_end:
                return None

            if ext_type == 0x0000:  # server_name
                if ext_size < 5:
                    return None
                name_list_len = int.from_bytes(handshake[pos:pos + 2], 'big')
                sn_pos = pos + 2
                sn_end = min(sn_pos + name_list_len, pos + ext_size)
                while sn_pos + 3 <= sn_end:
                    name_type = handshake[sn_pos]
                    name_len = int.from_bytes(handshake[sn_pos + 1:sn_pos + 3], 'big')
                    sn_pos += 3
                    if sn_pos + name_len > sn_end:
                        return None
                    if name_type == 0x00:  # host_name
                        sni = handshake[sn_pos:sn_pos + name_len].decode('utf-8', errors='ignore')
                        return sni or None
                    sn_pos += name_len
            pos += ext_size
    except Exception:
        pass
    return None


def extract_quic_sni(data: bytes) -> str | None:
    """Convenience helper to extract SNI from a single QUIC Initial packet."""
    res = decrypt_quic_initial(data)
    if res is None:
        return None
    _dcid, segments = res
    seg_map = dict(segments)
    hs = reassemble_crypto(seg_map)
    if not hs:
        return None
    return extract_sni_from_handshake(hs)

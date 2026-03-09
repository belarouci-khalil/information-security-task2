/* ==========================================================
   AES implementation ported from C to JavaScript
   Supports AES-128, AES-192, AES-256  |  Modes: ECB, CBC, CFB
   ========================================================== */

// ── Constants ──────────────────────────────────────────────

const SBOX = new Uint8Array([
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]);

const INV_SBOX = new Uint8Array([
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
]);

const RCON = new Uint8Array([0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]);

// Fixed IV (matches the C code)
export const FIXED_IV = new Uint8Array([
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
]);

// ── GF(2^8) helpers ─────────────────────────────────────────

function xtime(x) {
    return ((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00)) & 0xff;
}

function gmul(a, b) {
    let res = 0;
    a &= 0xff;
    while (b) {
        if (b & 1) res ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return res & 0xff;
}

// ── Key expansion ────────────────────────────────────────────

function aesInit(key) {
    const keyLen = key.length;
    let Nk, Nr;
    if (keyLen === 16) { Nk = 4; Nr = 10; }
    else if (keyLen === 24) { Nk = 6; Nr = 12; }
    else { Nk = 8; Nr = 14; }

    const totalWords = 4 * (Nr + 1);
    const rk = new Uint8Array(totalWords * 4);
    rk.set(key);

    for (let i = Nk; i < totalWords; i++) {
        const temp = rk.slice((i - 1) * 4, i * 4);

        if (i % Nk === 0) {
            const t = temp[0];
            temp[0] = temp[1]; temp[1] = temp[2]; temp[2] = temp[3]; temp[3] = t;
            temp[0] = SBOX[temp[0]]; temp[1] = SBOX[temp[1]];
            temp[2] = SBOX[temp[2]]; temp[3] = SBOX[temp[3]];
            temp[0] ^= RCON[i / Nk];
        } else if (Nk === 8 && (i % Nk) === 4) {
            temp[0] = SBOX[temp[0]]; temp[1] = SBOX[temp[1]];
            temp[2] = SBOX[temp[2]]; temp[3] = SBOX[temp[3]];
        }

        for (let j = 0; j < 4; j++)
            rk[i * 4 + j] = rk[(i - Nk) * 4 + j] ^ temp[j];
    }

    return { Nk, Nr, keyLen, roundKeys: rk };
}

// ── State helpers (column-major 4×4 matrix) ──────────────────

function loadState(input) {
    const s = Array.from({ length: 4 }, () => new Uint8Array(4));
    for (let c = 0; c < 4; c++)
        for (let r = 0; r < 4; r++)
            s[r][c] = input[c * 4 + r];
    return s;
}

function storeState(s, out) {
    for (let c = 0; c < 4; c++)
        for (let r = 0; r < 4; r++)
            out[c * 4 + r] = s[r][c];
}

function stateToHex(s) {
    let rows = [];
    for (let r = 0; r < 4; r++)
        rows.push(Array.from(s[r]).map(b => b.toString(16).padStart(2, '0')).join(' '));
    return rows.join('\n');
}

// ── The 4 AES transforms ─────────────────────────────────────

function subBytes(s) {
    for (let r = 0; r < 4; r++)
        for (let c = 0; c < 4; c++)
            s[r][c] = SBOX[s[r][c]];
}

function invSubBytes(s) {
    for (let r = 0; r < 4; r++)
        for (let c = 0; c < 4; c++)
            s[r][c] = INV_SBOX[s[r][c]];
}

function shiftRows(s) {
    let t;
    t = s[1][0]; s[1][0] = s[1][1]; s[1][1] = s[1][2]; s[1][2] = s[1][3]; s[1][3] = t;
    t = s[2][0]; s[2][0] = s[2][2]; s[2][2] = t;
    t = s[2][1]; s[2][1] = s[2][3]; s[2][3] = t;
    t = s[3][3]; s[3][3] = s[3][2]; s[3][2] = s[3][1]; s[3][1] = s[3][0]; s[3][0] = t;
}

function invShiftRows(s) {
    let t;
    t = s[1][3]; s[1][3] = s[1][2]; s[1][2] = s[1][1]; s[1][1] = s[1][0]; s[1][0] = t;
    t = s[2][0]; s[2][0] = s[2][2]; s[2][2] = t;
    t = s[2][1]; s[2][1] = s[2][3]; s[2][3] = t;
    t = s[3][0]; s[3][0] = s[3][1]; s[3][1] = s[3][2]; s[3][2] = s[3][3]; s[3][3] = t;
}

function mixColumns(s) {
    for (let c = 0; c < 4; c++) {
        const a = s[0][c], b = s[1][c], d = s[2][c], e = s[3][c];
        s[0][c] = gmul(2, a) ^ gmul(3, b) ^ d ^ e;
        s[1][c] = a ^ gmul(2, b) ^ gmul(3, d) ^ e;
        s[2][c] = a ^ b ^ gmul(2, d) ^ gmul(3, e);
        s[3][c] = gmul(3, a) ^ b ^ d ^ gmul(2, e);
    }
}

function invMixColumns(s) {
    for (let c = 0; c < 4; c++) {
        const a = s[0][c], b = s[1][c], d = s[2][c], e = s[3][c];
        s[0][c] = gmul(14, a) ^ gmul(11, b) ^ gmul(13, d) ^ gmul(9, e);
        s[1][c] = gmul(9, a) ^ gmul(14, b) ^ gmul(11, d) ^ gmul(13, e);
        s[2][c] = gmul(13, a) ^ gmul(9, b) ^ gmul(14, d) ^ gmul(11, e);
        s[3][c] = gmul(11, a) ^ gmul(13, b) ^ gmul(9, d) ^ gmul(14, e);
    }
}

function addRoundKey(s, rk, offset) {
    for (let c = 0; c < 4; c++)
        for (let r = 0; r < 4; r++)
            s[r][c] ^= rk[offset + c * 4 + r];
}

// ── Block encrypt/decrypt ─────────────────────────────────────

function aesEncryptBlock(ctx, inBlock, stepLog) {
    const { Nr, roundKeys: rk } = ctx;
    const s = loadState(inBlock);
    addRoundKey(s, rk, 0);

    for (let round = 1; round < Nr; round++) {
        subBytes(s);
        if (stepLog && round === 1) stepLog.subBytes = stateToHex(s);
        shiftRows(s);
        if (stepLog && round === 1) stepLog.shiftRows = stateToHex(s);
        mixColumns(s);
        if (stepLog && round === 1) stepLog.mixColumns = stateToHex(s);
        addRoundKey(s, rk, round * 16);
        if (stepLog && round === 1) stepLog.addRoundKey = stateToHex(s);
    }

    subBytes(s);
    shiftRows(s);
    addRoundKey(s, rk, Nr * 16);

    const out = new Uint8Array(16);
    storeState(s, out);
    return out;
}

function aesDecryptBlock(ctx, inBlock, stepLog) {
    const { Nr, roundKeys: rk } = ctx;
    const s = loadState(inBlock);
    addRoundKey(s, rk, Nr * 16);

    for (let round = Nr - 1; round >= 1; round--) {
        invShiftRows(s);
        if (stepLog && round === Nr - 1) stepLog.subBytes = stateToHex(s);
        invSubBytes(s);
        if (stepLog && round === Nr - 1) stepLog.shiftRows = stateToHex(s);
        addRoundKey(s, rk, round * 16);
        if (stepLog && round === Nr - 1) stepLog.addRoundKey = stateToHex(s);
        invMixColumns(s);
        if (stepLog && round === Nr - 1) stepLog.mixColumns = stateToHex(s);
    }

    invShiftRows(s);
    invSubBytes(s);
    addRoundKey(s, rk, 0);

    const out = new Uint8Array(16);
    storeState(s, out);
    return out;
}

// ── PKCS7 padding ─────────────────────────────────────────────

function pkcs7Pad(data) {
    const pad = 16 - (data.length % 16);
    const out = new Uint8Array(data.length + pad);
    out.set(data);
    out.fill(pad, data.length);
    return out;
}

function pkcs7Unpad(data) {
    const pad = data[data.length - 1];
    if (pad < 1 || pad > 16) return data;
    return data.slice(0, data.length - pad);
}

// ── Modes: ECB, CBC, CFB ──────────────────────────────────────
//   All chaining arrays (prev, reg) are kept as fixed 16-byte
//   buffers updated in-place — matching the C memcpy approach.

function ecbEncrypt(ctx, data, stepLog) {
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i += 16)
        out.set(aesEncryptBlock(ctx, data.slice(i, i + 16), i === 0 ? stepLog : null), i);
    return out;
}

function ecbDecrypt(ctx, data, stepLog) {
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i += 16)
        out.set(aesDecryptBlock(ctx, data.slice(i, i + 16), i === 0 ? stepLog : null), i);
    return out;
}

function cbcEncrypt(ctx, data, iv, stepLog) {
    const out = new Uint8Array(data.length);
    const prev = new Uint8Array(16);
    prev.set(iv);                              // prev starts as IV

    for (let i = 0; i < data.length; i += 16) {
        // XOR plaintext block with prev
        const tmp = new Uint8Array(16);
        for (let j = 0; j < 16; j++) tmp[j] = data[i + j] ^ prev[j];

        const enc = aesEncryptBlock(ctx, tmp, i === 0 ? stepLog : null);

        // Write ciphertext and update prev in-place
        for (let j = 0; j < 16; j++) {
            out[i + j] = enc[j];
            prev[j] = enc[j];
        }
    }
    return out;
}

function cbcDecrypt(ctx, data, iv, stepLog) {
    const out = new Uint8Array(data.length);
    const prev = new Uint8Array(16);
    prev.set(iv);

    for (let i = 0; i < data.length; i += 16) {
        // Save ciphertext block before decryption (needed to update prev)
        const cipher = new Uint8Array(16);
        for (let j = 0; j < 16; j++) cipher[j] = data[i + j];

        const dec = aesDecryptBlock(ctx, cipher, i === 0 ? stepLog : null);

        // XOR with prev and update prev to current ciphertext block
        for (let j = 0; j < 16; j++) {
            out[i + j] = dec[j] ^ prev[j];
            prev[j] = cipher[j];
        }
    }
    return out;
}

function cfbEncrypt(ctx, data, iv, stepLog) {
    const out = new Uint8Array(data.length);
    const reg = new Uint8Array(16);
    reg.set(iv);

    for (let i = 0; i < data.length; i += 16) {
        const keystream = aesEncryptBlock(ctx, reg, i === 0 ? stepLog : null);
        const len = Math.min(16, data.length - i);

        // XOR plaintext with keystream → ciphertext
        for (let j = 0; j < len; j++) out[i + j] = data[i + j] ^ keystream[j];

        // Update reg in-place with ciphertext bytes (matches C: memcpy(reg, out+i, block))
        for (let j = 0; j < len; j++) reg[j] = out[i + j];
    }
    return out;
}

function cfbDecrypt(ctx, data, iv, stepLog) {
    const out = new Uint8Array(data.length);
    const reg = new Uint8Array(16);
    reg.set(iv);

    for (let i = 0; i < data.length; i += 16) {
        // CFB decrypt uses AES *encrypt* on the register — same as encrypt
        const keystream = aesEncryptBlock(ctx, reg, i === 0 ? stepLog : null);
        const len = Math.min(16, data.length - i);

        // XOR ciphertext with keystream → plaintext
        for (let j = 0; j < len; j++) out[i + j] = data[i + j] ^ keystream[j];

        // Update reg in-place with ciphertext bytes (matches C: memcpy(reg, in+i, block))
        for (let j = 0; j < len; j++) reg[j] = data[i + j];
    }
    return out;
}

// ── Key derivation (matches C derive_key) ─────────────────────

export function deriveKey(password, keyLen) {
    const key = new Uint8Array(keyLen);
    for (let i = 0; i < keyLen; i++)
        key[i] = (password.charCodeAt(i % password.length) ^ (i * 0x5A)) & 0xff;
    return key;
}

// ── Utility ───────────────────────────────────────────────────

export function toHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join(' ');
}

// ── Main AES process function ─────────────────────────────────

/**
 * @param {string} text        Plaintext (encrypt) or hex ciphertext (decrypt)
 * @param {string} password    Key string
 * @param {string} operation   'Encryption' | 'Decryption'
 * @param {string} mode        'ECB' | 'CBC' | 'CFB'
 * @param {number} keyLen      16 | 24 | 32
 */
export function aesProcess(text, password, operation, mode, keyLen) {
    try {
        const key = deriveKey(password, keyLen);
        const ctx = aesInit(key);
        const stepLog = { subBytes: '', shiftRows: '', mixColumns: '', addRoundKey: '' };
        const encoder = new TextEncoder();
        const decoder = new TextDecoder();

        let resultBytes;

        if (operation === 'Encryption') {
            const plainBytes = encoder.encode(text);
            const padded = mode === 'CFB' ? plainBytes : pkcs7Pad(plainBytes);

            if (mode === 'ECB') resultBytes = ecbEncrypt(ctx, padded, stepLog);
            else if (mode === 'CBC') resultBytes = cbcEncrypt(ctx, padded, FIXED_IV, stepLog);
            else resultBytes = cfbEncrypt(ctx, plainBytes, FIXED_IV, stepLog);

            return { result: toHex(resultBytes), resultRaw: resultBytes, steps: stepLog };

        } else {
            // Decryption: input expected as hex string (space-separated or compact)
            const hexStr = text.replace(/\s+/g, '');
            if (hexStr.length % 2 !== 0)
                return { result: '', steps: {}, error: 'Invalid hex: odd number of characters.' };

            const cipherBytes = new Uint8Array(hexStr.length / 2);
            for (let i = 0; i < cipherBytes.length; i++)
                cipherBytes[i] = parseInt(hexStr.substr(i * 2, 2), 16);

            if (mode === 'ECB') resultBytes = ecbDecrypt(ctx, cipherBytes, stepLog);
            else if (mode === 'CBC') resultBytes = cbcDecrypt(ctx, cipherBytes, FIXED_IV, stepLog);
            else resultBytes = cfbDecrypt(ctx, cipherBytes, FIXED_IV, stepLog);

            if (mode !== 'CFB') resultBytes = pkcs7Unpad(resultBytes);

            return { result: decoder.decode(resultBytes), resultRaw: resultBytes, steps: stepLog };
        }
    } catch (err) {
        return { result: '', steps: {}, error: err.message };
    }
}

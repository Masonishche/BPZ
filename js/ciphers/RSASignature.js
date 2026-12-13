import { CipherSystem } from '../core/CipherSystem.js';
import { RSACipher } from './RSACipher.js';

/**
 * Лабораторна робота №6 — Електронний цифровий підпис (ЕЦП) на основі алгоритму RSA.
 *
 * Схема (як RSACryptoServiceProvider.SignHash(hash, "sha1") у .NET):
 *   Створення підпису:
 *     1. H = SHA-1(повідомлення) — 160-бітовий дайджест.
 *     2. EM = 00 01 FF…FF 00 || DigestInfo(SHA-1) || H   (доповнення PKCS#1 v1.5).
 *     3. S = EM^d mod n — шифрування дайджесту закритим ключем (d, n).
 *   Перевірка підпису:
 *     1. H' = SHA-1(отримане повідомлення).
 *     2. EM' = S^e mod n — розшифрування підпису відкритим ключем (e, n).
 *     3. Підпис дійсний, якщо EM' збігається з очікуваним EM для H'.
 *
 * Ключі можна згенерувати або імпортувати у форматі XML .NET (<RSAKeyValue>…</RSAKeyValue>).
 */

/* ===================================================================
 *  SHA-1 (FIPS 180-4)
 * =================================================================== */
export function sha1(bytes) {
    const rotl = (x, n) => (x << n) | (x >>> (32 - n));
    const bitLen = bytes.length * 8;

    // Доповнення: біт 1, нулі, довжина повідомлення (64 біти)
    const total = Math.ceil((bytes.length + 9) / 64) * 64;
    const msg = new Uint8Array(total);
    msg.set(bytes);
    msg[bytes.length] = 0x80;
    const view = new DataView(msg.buffer);
    view.setUint32(total - 8, Math.floor(bitLen / 0x100000000));
    view.setUint32(total - 4, bitLen >>> 0);

    let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    const w = new Uint32Array(80);

    for (let off = 0; off < total; off += 64) {
        for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
        for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

        let a = h0, b = h1, c = h2, d = h3, e = h4;
        for (let i = 0; i < 80; i++) {
            let f, k;
            if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else             { f = b ^ c ^ d;                   k = 0xCA62C1D6; }
            const temp = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
            e = d; d = c; c = rotl(b, 30) >>> 0; b = a; a = temp;
        }
        h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0;
        h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
    }

    const out = new Uint8Array(20);
    const ov = new DataView(out.buffer);
    [h0, h1, h2, h3, h4].forEach((h, i) => ov.setUint32(i * 4, h));
    return out;
}

/* ===================================================================
 *  Допоміжні перетворення
 * =================================================================== */
const Conv = {
    toHex: (bytes) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('').toUpperCase(),

    fromHex(hex) {
        const clean = hex.replace(/[\s-]+/g, '');
        if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) throw new Error("Некоректний HEX-рядок підпису.");
        return Uint8Array.from(clean.match(/../g) || [], h => parseInt(h, 16));
    },

    toBase64(bytes) {
        let bin = '';
        for (const b of bytes) bin += String.fromCharCode(b);
        return btoa(bin);
    },

    fromBase64(b64) {
        try {
            return Uint8Array.from(atob(b64.replace(/\s+/g, '')), c => c.charCodeAt(0));
        } catch {
            throw new Error("Некоректний рядок Base64.");
        }
    },

    bytesToBigInt(bytes) {
        let n = 0n;
        for (const b of bytes) n = (n << 8n) | BigInt(b);
        return n;
    },

    /** BigInt -> масив байтів фіксованої (або мінімальної) довжини */
    bigIntToBytes(n, length) {
        let hex = n.toString(16);
        if (hex.length % 2) hex = '0' + hex;
        let bytes = Conv.fromHex(hex);
        if (length !== undefined) {
            if (bytes.length > length) throw new Error("Число не вміщується у задану довжину.");
            const out = new Uint8Array(length);
            out.set(bytes, length - bytes.length);
            bytes = out;
        }
        return bytes;
    }
};

/* Префікс DigestInfo для SHA-1 (ASN.1 DER): SEQUENCE { AlgorithmIdentifier sha1, OCTET STRING (20 байт) } */
const SHA1_DIGEST_INFO = Uint8Array.from([
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14
]);

export class RSASignature extends CipherSystem {

    static MIN_KEY_BITS = 368; // 46 байт: 3 + 8 (мінімум FF) + 35 (DigestInfo + геш)

    /** Чисельний приклад з методичних вказівок: 1024-бітний ключ і підпис повідомлення "Hello world!" */
    static EXAMPLE_MESSAGE = 'Hello world!';
    static EXAMPLE_KEY_XML =
        '<RSAKeyValue><Modulus>mJ32CjZjzD2Qw4oRc/3O4xyVBLLPHeXELhIa9kwPhPCERkhuvROalKgfodSgOrVr2K9TgTAMw3Ua4Q9O/vWhJRzsQPcSEYc5wJuHU9QY0a9jPn7WJQY91uCwfA54GsVYTLo2VI60DEtuES7Dhlj4VK5KemvudEkmHiY8/BfO0XM=</Modulus>' +
        '<Exponent>AQAB</Exponent>' +
        '<P>z9JDG1Avu9q5LlBNG6NQcxdhZc+HnJsQahjmza/fZb6T/K0tThAjAM18dH2gCCac05oJn2QEyCbtW5RgQ3lgvQ==</P>' +
        '<Q>u/9yCtIK1GjfS16K5pNkSqdVZr2QDHbjy0cHiO7LfKBtWugUyN3FCSSUBooF2DmNFvRKDm1mZ4iPP7nMsqYV7w==</Q>' +
        '<DP>burHyjIX5+kq4J8XKGMXsvWNlCsZM+pG7nlv5eOyFbmLflZnUbynEeyaOgo6eV8yYHVcIWfebXzpPfGJFzoW+Q==</DP>' +
        '<DQ>hZeph6zoyzZW7u0ZEW7NxwsP8flk4qadizdHUHQ4n7A05XOkSXTmbm/SzK7KJnQHIbeo5IWzToFJIkS7BHxnew==</DQ>' +
        '<InverseQ>jbhzN1BGEp4rA8njVFoHv8nYoywX0fG0tVoeMkuu+V5St81pD5oY5rz+OMksTxD+scpSF8DnhEewtBPMDOTJDg==</InverseQ>' +
        '<D>P2uU7NWBT0RePgPIEO1t5c7g1h0AGKp8hbCcZ7Ff2ZyhOxuqeQQGfrQGwRc8pmjxsg/ZoZu4Ehk93DyiVSz5k3AfGe7vW+Mwk6jM71deoSyBdKpP1S/cpssOJHY781Tcx8jqqmP/gN19jEUkU7mJcmv4ahkis79THvo/FvAmkJE=</D></RSAKeyValue>';
    static EXAMPLE_SIGNATURE =
        'RyXRE19xXC/PosbpPIObEG8fiySBzVmaUGJlLDnStjZ11SVDd7dACvheMzj4AjqlPVmuwBRIFcdv0C4iwPPYuXbNzc8d5CuvfUMUwxJLVOSxexFKbiJgAZE64Vk5WEABqh6Y+oHB9DXw8nLf7tHCdHa28sPlp6+WjKwUmJK3oZg=';

    /* ================================================================
     *  Ключі: генерація, імпорт та експорт у форматі XML .NET
     * ================================================================ */

    /** Генерація пари ключів «відкритий — закритий» (використовує методи з лабораторної RSA) */
    static generateKeyPair(bits) {
        const k = RSACipher.generateKeyPair(bits);
        return { n: k.n, e: k.e, d: k.d, p: k.p, q: k.q };
    }

    /** Імпорт ключа з XML (аналог RSACryptoServiceProvider.FromXmlString) */
    static fromXml(xml) {
        const tag = (name) => {
            const m = xml.match(new RegExp(`<${name}>([^<]*)</${name}>`));
            return m ? Conv.bytesToBigInt(Conv.fromBase64(m[1])) : null;
        };
        const n = tag('Modulus');
        const e = tag('Exponent');
        if (!n || !e) throw new Error("XML не містить елементів <Modulus> та <Exponent>.");
        const key = { n, e, d: tag('D'), p: tag('P'), q: tag('Q') };
        if (key.p && key.q && key.p * key.q !== n) throw new Error("Некоректний ключ: P · Q ≠ Modulus.");
        return key;
    }

    /** Експорт ключа в XML (аналог ToXmlString(includePrivate)) */
    static toXml(key, includePrivate = false) {
        const b64 = (v) => Conv.toBase64(Conv.bigIntToBytes(v));
        let xml = `<RSAKeyValue><Modulus>${b64(key.n)}</Modulus><Exponent>${b64(key.e)}</Exponent>`;
        if (includePrivate && key.d) {
            if (key.p && key.q) {
                const dp = key.d % (key.p - 1n);
                const dq = key.d % (key.q - 1n);
                const inverseQ = RSACipher.modInverse(key.q, key.p);
                xml += `<P>${b64(key.p)}</P><Q>${b64(key.q)}</Q><DP>${b64(dp)}</DP>` +
                       `<DQ>${b64(dq)}</DQ><InverseQ>${b64(inverseQ)}</InverseQ>`;
            }
            xml += `<D>${b64(key.d)}</D>`;
        }
        return xml + `</RSAKeyValue>`;
    }

    static keyBytes(n) {
        return Math.ceil(RSACipher.bitLength(n) / 8);
    }

    /* ================================================================
     *  Підпис і перевірка
     * ================================================================ */

    /** Формування блоку EM = 00 01 FF…FF 00 || DigestInfo || H (PKCS#1 v1.5) */
    static encodeHash(hash, k) {
        const t = new Uint8Array(SHA1_DIGEST_INFO.length + hash.length);
        t.set(SHA1_DIGEST_INFO);
        t.set(hash, SHA1_DIGEST_INFO.length);
        if (k < t.length + 11) {
            throw new Error(`Ключ занадто короткий для підпису SHA-1: потрібно не менше ${RSASignature.MIN_KEY_BITS} біт.`);
        }
        const em = new Uint8Array(k);
        em[0] = 0x00;
        em[1] = 0x01;
        em.fill(0xff, 2, k - t.length - 1);
        em[k - t.length - 1] = 0x00;
        em.set(t, k - t.length);
        return em;
    }

    /**
     * Підписування повідомлення закритим ключем (d, n): S = EM^d mod n
     * Повертає геш і підпис у вигляді байтів.
     */
    sign(message, key) {
        if (!key || !key.d) throw new Error("Закритий ключ не задано. Сформуйте або імпортуйте ключ із елементом <D>.");
        const hash = sha1(new TextEncoder().encode(message));
        const k = RSASignature.keyBytes(key.n);
        const em = RSASignature.encodeHash(hash, k);
        const s = RSACipher.modPow(Conv.bytesToBigInt(em), key.d, key.n);
        return { hash, signature: Conv.bigIntToBytes(s, k) };
    }

    /**
     * Перевірка підпису відкритим ключем (e, n): EM' = S^e mod n
     * Повертає геш повідомлення, геш, відновлений з підпису, і вердикт.
     */
    verify(message, signatureBytes, key) {
        if (!key || !key.n || !key.e) throw new Error("Відкритий ключ не задано.");
        const hash = sha1(new TextEncoder().encode(message));
        const k = RSASignature.keyBytes(key.n);
        const s = Conv.bytesToBigInt(signatureBytes);
        if (signatureBytes.length !== k || s >= key.n) {
            return { hash, recoveredHash: null, valid: false };
        }
        const em = Conv.bigIntToBytes(RSACipher.modPow(s, key.e, key.n), k);
        const expected = RSASignature.encodeHash(hash, k);
        const valid = em.every((b, i) => b === expected[i]);

        // Для звіту: геш, який "сидить" у розшифрованому підписі (останні 20 байт блоку)
        const prefixOk = em[0] === 0 && em[1] === 1;
        const recoveredHash = prefixOk ? em.slice(k - 20) : null;
        return { hash, recoveredHash, valid };
    }

    /* ================================================================
     *  Інтерфейс CipherSystem: encrypt = підписати, decrypt = перевірити
     * ================================================================ */

    validateKey(params) {
        if (!params) throw new Error("Параметри підпису не задано.");
        return params;
    }

    parseSignature(text, format) {
        if (!text || !text.trim()) throw new Error("Вставте підпис для перевірки у поле «Підпис».");
        return format === 'hex' ? Conv.fromHex(text) : Conv.fromBase64(text);
    }

    formatSignature(bytes, format) {
        return format === 'hex' ? Conv.toHex(bytes) : Conv.toBase64(bytes);
    }

    encrypt(message, params) {
        const { privateKey, format } = this.validateKey(params);
        const { hash, signature } = this.sign(message, privateKey);
        const sig = this.formatSignature(signature, format);
        return {
            signature: sig,
            report: `Геш SHA-1 повідомлення:\n${Conv.toHex(hash)}\n\n` +
                    `Цифровий підпис (${format === 'hex' ? 'HEX' : 'Base64'}):\n${sig}`
        };
    }

    decrypt(message, params) {
        const { publicKey, signature, format } = this.validateKey(params);
        const { hash, recoveredHash, valid } = this.verify(message, this.parseSignature(signature, format), publicKey);
        return {
            valid,
            report: `Геш SHA-1 отриманого повідомлення:\n${Conv.toHex(hash)}\n\n` +
                    `Геш, розшифрований з підпису відкритим ключем:\n${recoveredHash ? Conv.toHex(recoveredHash) : '— (підпис не розпізнано)'}\n\n` +
                    `Результат перевірки: ${valid ? 'ПІДПИС ДІЙСНИЙ ✔' : 'ПІДПИС НЕДІЙСНИЙ ✘'}`
        };
    }
}
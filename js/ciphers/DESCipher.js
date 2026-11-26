import { CipherSystem } from '../core/CipherSystem.js';

/**
 * Лабораторна робота №4 — Симетричне блокове шифрування DES.
 *
 * Браузерний Web Crypto API не підтримує DES, тому алгоритм
 * реалізовано "з нуля" за стандартом FIPS 46-3.
 *
 * Підтримувані режими роботи (як у DESCryptoServiceProvider .NET + CTR):
 *   ECB — електронна кодова книга (кожен блок окремо, без IV);
 *   CBC — зчеплення блоків шифротексту;
 *   CFB — зворотний зв'язок за шифротекстом (повноблоковий);
 *   OFB — зворотний зв'язок за виходом шифру;
 *   CTR — режим лічильника.
 *
 * ECB та CBC використовують доповнення PKCS#7, потокові режими (CFB, OFB, CTR) — без доповнення.
 */


 //  Допоміжні функції перетворення даних
const encoder = new TextEncoder();

export const Bytes = {
    fromText: (text) => encoder.encode(text),

    toText(bytes) {
        try {
            return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        } catch {
            throw new Error("Не вдалося розшифрувати: результат не є коректним текстом. Перевірте ключ, IV та режим.");
        }
    },

    fromHex(hex) {
        const clean = hex.replace(/\s+/g, '');
        if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
            throw new Error("Некоректний HEX-рядок (дозволені символи 0-9, A-F, парна довжина).");
        }
        const out = new Uint8Array(clean.length / 2);
        for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
        return out;
    },

    toHex: (bytes) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('').toUpperCase(),

    fromBase64(b64) {
        try {
            const bin = atob(b64.replace(/\s+/g, ''));
            return Uint8Array.from(bin, ch => ch.charCodeAt(0));
        } catch {
            throw new Error("Некоректний рядок Base64.");
        }
    },

    toBase64(bytes) {
        let bin = '';
        for (const b of bytes) bin += String.fromCharCode(b);
        return btoa(bin);
    },

    xor(a, b) {
        const out = new Uint8Array(a.length);
        for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
        return out;
    },

    random(n) {
        const out = new Uint8Array(n);
        crypto.getRandomValues(out);
        return out;
    }
};

 //  DES (FIPS 46-3) — 64-бітний блок, 56-бітний ключ (8 байт з бітами парності)
const DES_TABLES = {
    // Початкова перестановка IP
    IP: [58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4, 62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
         57,49,41,33,25,17,9,1, 59,51,43,35,27,19,11,3, 61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7],
    // Кінцева перестановка IP^-1
    FP: [40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31, 38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
         36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27, 34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25],
    // Розширення E (32 -> 48 біт)
    E: [32,1,2,3,4,5, 4,5,6,7,8,9, 8,9,10,11,12,13, 12,13,14,15,16,17,
        16,17,18,19,20,21, 20,21,22,23,24,25, 24,25,26,27,28,29, 28,29,30,31,32,1],
    // Перестановка P після S-блоків
    P: [16,7,20,21,29,12,28,17, 1,15,23,26,5,18,31,10, 2,8,24,14,32,27,3,9, 19,13,30,6,22,11,4,25],
    // Вибір ключа PC-1 (64 -> 56 біт) та PC-2 (56 -> 48 біт)
    PC1: [57,49,41,33,25,17,9, 1,58,50,42,34,26,18, 10,2,59,51,43,35,27, 19,11,3,60,52,44,36,
          63,55,47,39,31,23,15, 7,62,54,46,38,30,22, 14,6,61,53,45,37,29, 21,13,5,28,20,12,4],
    PC2: [14,17,11,24,1,5, 3,28,15,6,21,10, 23,19,12,4,26,8, 16,7,27,20,13,2,
          41,52,31,37,47,55, 30,40,51,45,33,48, 44,49,39,56,34,53, 46,42,50,36,29,32],
    // Кількість циклічних зсувів для кожного з 16 раундів
    SHIFTS: [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1],
    // 8 S-блоків (4 рядки x 16 стовпців)
    S: [
        [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
         4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
        [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
         0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
        [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
         13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
        [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
         10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
        [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
         4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
        [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
         9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
        [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
         1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
        [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
         7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
    ]
};

class DESCore {
    static BLOCK_SIZE = 8;

    constructor(key) {
        if (key.length !== 8) throw new Error("Ключ DES повинен мати довжину 8 байт (64 біти).");
        this.subkeys = DESCore.generateSubkeys(DESCore.toBits(key));
    }

    static toBits(bytes) {
        const bits = new Uint8Array(bytes.length * 8);
        for (let i = 0; i < bits.length; i++) bits[i] = (bytes[i >> 3] >> (7 - (i & 7))) & 1;
        return bits;
    }

    static fromBits(bits) {
        const bytes = new Uint8Array(bits.length / 8);
        for (let i = 0; i < bits.length; i++) bytes[i >> 3] |= bits[i] << (7 - (i & 7));
        return bytes;
    }

    static permute(bits, table) {
        return Uint8Array.from(table, pos => bits[pos - 1]);
    }

    /** Генерація 16 раундових підключів по 48 біт */
    static generateSubkeys(keyBits) {
        const cd = DESCore.permute(keyBits, DES_TABLES.PC1);
        let C = Array.from(cd.slice(0, 28));
        let D = Array.from(cd.slice(28));
        const subkeys = [];
        for (const shift of DES_TABLES.SHIFTS) {
            C = C.slice(shift).concat(C.slice(0, shift));
            D = D.slice(shift).concat(D.slice(0, shift));
            subkeys.push(DESCore.permute(Uint8Array.from(C.concat(D)), DES_TABLES.PC2));
        }
        return subkeys;
    }

    /** Функція Фейстеля f(R, K) */
    static feistel(R, K) {
        const x = DESCore.permute(R, DES_TABLES.E).map((b, i) => b ^ K[i]);
        const out = new Uint8Array(32);
        for (let s = 0; s < 8; s++) {
            const b = x.subarray(s * 6, s * 6 + 6);
            const row = (b[0] << 1) | b[5];
            const col = (b[1] << 3) | (b[2] << 2) | (b[3] << 1) | b[4];
            const val = DES_TABLES.S[s][row * 16 + col];
            for (let j = 0; j < 4; j++) out[s * 4 + j] = (val >> (3 - j)) & 1;
        }
        return DESCore.permute(out, DES_TABLES.P);
    }

    processBlock(block, subkeys) {
        const bits = DESCore.permute(DESCore.toBits(block), DES_TABLES.IP);
        let L = bits.slice(0, 32);
        let R = bits.slice(32);
        for (let round = 0; round < 16; round++) {
            const f = DESCore.feistel(R, subkeys[round]);
            const newR = L.map((b, i) => b ^ f[i]);
            L = R;
            R = newR;
        }
        const preOutput = new Uint8Array(64);
        preOutput.set(R, 0);   // після 16-го раунду половини міняються місцями
        preOutput.set(L, 32);
        return DESCore.fromBits(DESCore.permute(preOutput, DES_TABLES.FP));
    }

    encryptBlock(block) { return this.processBlock(block, this.subkeys); }
    decryptBlock(block) { return this.processBlock(block, [...this.subkeys].reverse()); }
}

//  Режими роботи блокових шифрів
const BlockModes = {
    pad(data, bs) {
        const n = bs - (data.length % bs);
        const out = new Uint8Array(data.length + n);
        out.set(data);
        out.fill(n, data.length);
        return out;
    },

    unpad(data, bs) {
        const n = data[data.length - 1];
        if (data.length === 0 || n < 1 || n > bs || data.length < n ||
            data.subarray(data.length - n).some(b => b !== n)) {
            throw new Error("Помилка доповнення (PKCS#7): ймовірно, неправильний ключ, IV або режим.");
        }
        return data.slice(0, data.length - n);
    },

    incrementCounter(counter) {
        const c = Uint8Array.from(counter);
        for (let i = c.length - 1; i >= 0; i--) {
            c[i] = (c[i] + 1) & 0xff;
            if (c[i] !== 0) break;
        }
        return c;
    },

    encrypt(core, mode, data, iv) {
        const bs = core.constructor.BLOCK_SIZE;
        if (mode === 'ECB' || mode === 'CBC') {
            const padded = this.pad(data, bs);
            const out = new Uint8Array(padded.length);
            let prev = iv;
            for (let i = 0; i < padded.length; i += bs) {
                let block = padded.subarray(i, i + bs);
                if (mode === 'CBC') block = Bytes.xor(block, prev);
                prev = core.encryptBlock(block);
                out.set(prev, i);
            }
            return out;
        }
        return this.stream(core, mode, data, iv, true);
    },

    decrypt(core, mode, data, iv) {
        const bs = core.constructor.BLOCK_SIZE;
        if (mode === 'ECB' || mode === 'CBC') {
            if (data.length === 0 || data.length % bs !== 0) {
                throw new Error(`Довжина шифротексту має бути кратною ${bs} байтам для режиму ${mode}.`);
            }
            const out = new Uint8Array(data.length);
            let prev = iv;
            for (let i = 0; i < data.length; i += bs) {
                const block = data.subarray(i, i + bs);
                let plain = core.decryptBlock(block);
                if (mode === 'CBC') { plain = Bytes.xor(plain, prev); prev = block; }
                out.set(plain, i);
            }
            return this.unpad(out, bs);
        }
        return this.stream(core, mode, data, iv, false);
    },

    /** Потокові режими CFB / OFB / CTR — використовують лише операцію шифрування блоку */
    stream(core, mode, data, iv, encrypting) {
        const bs = core.constructor.BLOCK_SIZE;
        const out = new Uint8Array(data.length);
        let register = Uint8Array.from(iv);
        for (let i = 0; i < data.length; i += bs) {
            const chunk = data.subarray(i, i + bs);
            const gamma = core.encryptBlock(register);
            const result = Bytes.xor(chunk, gamma);
            out.set(result, i);

            if (mode === 'CFB') register = encrypting ? result : Uint8Array.from(chunk);
            else if (mode === 'OFB') register = gamma;
            else if (mode === 'CTR') register = this.incrementCounter(register);
        }
        return out;
    }
};

//  Клас-обгортка, сумісний з інтерфейсом CipherSystem
export class DESCipher extends CipherSystem {
    static BLOCK_SIZE = 8;   // розмір блоку DES — 8 байт (64 біти)
    static KEY_SIZE = 8;     // розмір ключа DES — 8 байт (64 біти, з них 56 значущих)
    static MODES = ['ECB', 'CBC', 'CFB', 'OFB', 'CTR'];

    /** Генерація випадкового ключа та IV у HEX */
    static generate() {
        return {
            key: Bytes.toHex(Bytes.random(DESCipher.KEY_SIZE)),
            iv: Bytes.toHex(Bytes.random(DESCipher.BLOCK_SIZE))
        };
    }

    parseBytes(value, format, label) {
        if (!value) throw new Error(`Поле «${label}» не може бути порожнім.`);
        return format === 'hex' ? Bytes.fromHex(value) : Bytes.fromText(value);
    }

    validateKey(params) {
        if (!params) throw new Error("Некоректні параметри шифрування.");
        if (!DESCipher.MODES.includes(params.mode)) throw new Error("Невідомий режим шифрування.");

        const key = this.parseBytes(params.key, params.keyFormat, 'Ключ');
        if (key.length !== DESCipher.KEY_SIZE) {
            throw new Error(`Ключ DES має бути ${DESCipher.KEY_SIZE} байт (зараз: ${key.length}).`);
        }

        let iv = null;
        if (params.mode !== 'ECB') {
            iv = this.parseBytes(params.iv, params.ivFormat, 'Вектор ініціалізації (IV)');
            if (iv.length !== DESCipher.BLOCK_SIZE) {
                throw new Error(`IV для DES має бути ${DESCipher.BLOCK_SIZE} байт (зараз: ${iv.length}).`);
            }
        }
        return { core: new DESCore(key), mode: params.mode, iv, outputFormat: params.outputFormat };
    }

    encrypt(text, params) {
        const { core, mode, iv, outputFormat } = this.validateKey(params);
        const cipherBytes = BlockModes.encrypt(core, mode, Bytes.fromText(text), iv);
        return outputFormat === 'base64' ? Bytes.toBase64(cipherBytes) : Bytes.toHex(cipherBytes);
    }

    decrypt(text, params) {
        const { core, mode, iv, outputFormat } = this.validateKey(params);
        const cipherBytes = outputFormat === 'base64' ? Bytes.fromBase64(text) : Bytes.fromHex(text);
        return Bytes.toText(BlockModes.decrypt(core, mode, cipherBytes, iv));
    }
}

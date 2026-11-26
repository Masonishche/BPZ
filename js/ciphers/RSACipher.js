import { CipherSystem } from '../core/CipherSystem.js';

/**
 * Лабораторна робота №5 — Шифрування з відкритим ключем на основі алгоритму RSA.
 *
 * Схема RSA:
 *   1. Обираються два різні прості числа p і q.
 *   2. n = p · q — модуль;  φ(n) = (p − 1)(q − 1) — функція Ейлера.
 *   3. Обирається відкрита експонента e: 1 < e < φ(n), НСД(e, φ(n)) = 1.
 *   4. Обчислюється закрита експонента d: d · e ≡ 1 (mod φ(n)).
 *   Відкритий ключ — (e, n), закритий ключ — (d, n).
 *
 *   Шифрування:    c = m^e mod n
 *   Розшифрування: m = c^d mod n
 *
 * Усі обчислення виконуються з типом BigInt, тому підтримуються ключі будь-якої довжини.
 */
export class RSACipher extends CipherSystem {

    //  Математичні функції

    /** Піднесення до степеня за модулем (швидке, методом "квадрат-множення") */
    static modPow(base, exp, mod) {
        if (mod === 1n) return 0n;
        let result = 1n;
        base %= mod;
        while (exp > 0n) {
            if (exp & 1n) result = (result * base) % mod;
            base = (base * base) % mod;
            exp >>= 1n;
        }
        return result;
    }

    /** Найбільший спільний дільник (алгоритм Евкліда) */
    static gcd(a, b) {
        while (b) [a, b] = [b, a % b];
        return a;
    }

    /** Обернений елемент за модулем (розширений алгоритм Евкліда): a · x ≡ 1 (mod m) */
    static modInverse(a, m) {
        let [oldR, r] = [a % m, m];
        let [oldS, s] = [1n, 0n];
        while (r !== 0n) {
            const q = oldR / r;
            [oldR, r] = [r, oldR - q * r];
            [oldS, s] = [s, oldS - q * s];
        }
        if (oldR !== 1n) throw new Error("Обернений елемент не існує: e та φ(n) не взаємно прості.");
        return ((oldS % m) + m) % m;
    }

    static bitLength(n) {
        return n.toString(2).length;
    }

    /** Випадкове BigInt із заданою кількістю біт (старший біт завжди 1) */
    static randomBits(bits) {
        const bytes = new Uint8Array(Math.ceil(bits / 8));
        crypto.getRandomValues(bytes);
        let n = 0n;
        for (const b of bytes) n = (n << 8n) | BigInt(b);
        const extra = BigInt(bytes.length * 8 - bits);
        n >>= extra;
        return n | (1n << BigInt(bits - 1));
    }

    /** Випадкове BigInt у діапазоні [min, max] */
    static randomRange(min, max) {
        const range = max - min + 1n;
        const bits = RSACipher.bitLength(range);
        let r;
        do {
            r = RSACipher.randomBits(bits + 8) % range;
        } while (r < 0n);
        return min + r;
    }

    /** Перевірка на простоту: тест Міллера — Рабіна */
    static isProbablePrime(n, rounds = 24) {
        if (n < 2n) return false;
        const small = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];
        for (const p of small) {
            if (n === p) return true;
            if (n % p === 0n) return false;
        }
        let d = n - 1n, s = 0n;
        while ((d & 1n) === 0n) { d >>= 1n; s++; }

        for (let i = 0; i < rounds; i++) {
            const a = RSACipher.randomRange(2n, n - 2n);
            let x = RSACipher.modPow(a, d, n);
            if (x === 1n || x === n - 1n) continue;
            let composite = true;
            for (let r = 1n; r < s; r++) {
                x = (x * x) % n;
                if (x === n - 1n) { composite = false; break; }
            }
            if (composite) return false;
        }
        return true;
    }

    /** Генерація випадкового простого числа заданої розрядності */
    static generatePrime(bits) {
        while (true) {
            const candidate = RSACipher.randomBits(bits) | 1n;
            if (RSACipher.isProbablePrime(candidate)) return candidate;
        }
    }
    //  Генерація пари ключів «відкритий — закритий»

    /**
     * Обчислення ключів з заданих p, q, e.
     * Повертає всі проміжні значення, щоб їх можна було показати в діалозі.
     */
    static buildKeyPair(p, q, e) {
        p = RSACipher.toBigInt(p, 'p');
        q = RSACipher.toBigInt(q, 'q');
        e = RSACipher.toBigInt(e, 'e');

        if (!RSACipher.isProbablePrime(p)) throw new Error(`Число p = ${p} не є простим.`);
        if (!RSACipher.isProbablePrime(q)) throw new Error(`Число q = ${q} не є простим.`);
        if (p === q) throw new Error("Числа p і q повинні бути різними.");

        const n = p * q;
        const phi = (p - 1n) * (q - 1n);
        if (e <= 1n || e >= phi) throw new Error(`Експонента e повинна задовольняти 1 < e < φ(n) = ${phi}.`);
        if (RSACipher.gcd(e, phi) !== 1n) {
            throw new Error(`e = ${e} та φ(n) = ${phi} не взаємно прості (НСД = ${RSACipher.gcd(e, phi)}).`);
        }
        const d = RSACipher.modInverse(e, phi);
        return { p, q, n, phi, e, d };
    }

    /**
     * Генерація випадкової пари ключів: модуль n має приблизно modulusBits біт.
     * Відкрита експонента — 65537 (стандарт), а для малих ключів — найменше підходяще значення.
     */
    static generateKeyPair(modulusBits) {
        const half = Math.max(4, Math.floor(modulusBits / 2));
        while (true) {
            const p = RSACipher.generatePrime(half);
            let q = RSACipher.generatePrime(modulusBits - half);
            if (p === q) continue;
            const phi = (p - 1n) * (q - 1n);

            let e = 65537n;
            if (e >= phi || RSACipher.gcd(e, phi) !== 1n) {
                e = 3n;
                while (RSACipher.gcd(e, phi) !== 1n) e += 2n;
            }
            return RSACipher.buildKeyPair(p, q, e);
        }
    }

    static toBigInt(value, label) {
        const str = String(value ?? '').trim();
        if (!/^\d+$/.test(str)) throw new Error(`Значення «${label}» має бути цілим додатним числом.`);
        return BigInt(str);
    }

    //  Перетворення тексту в блоки чисел і назад

    /** Скільки байт тексту поміщається в один блок, щоб число m було менше n */
    static blockSize(n) {
        return Math.floor((RSACipher.bitLength(n) - 1) / 8);
    }

    static textToBlocks(text, n) {
        const k = RSACipher.blockSize(n);
        if (k < 1) throw new Error("Модуль n занадто малий для шифрування тексту (потрібно n > 255). Оберіть режим «Числа» або більші p і q.");
        const bytes = new TextEncoder().encode(text);
        const blocks = [];
        for (let i = 0; i < bytes.length; i += k) {
            let m = 0n;
            for (let j = 0; j < k; j++) m = (m << 8n) | BigInt(bytes[i + j] ?? 0); // останній блок доповнюється нулями
            blocks.push(m);
        }
        return blocks;
    }

    static blocksToText(blocks, n) {
        const k = RSACipher.blockSize(n);
        const bytes = [];
        for (let m of blocks) {
            if (m >= (1n << BigInt(8 * k))) {
                throw new Error("Розшифрований блок не відповідає тексту. Перевірте закритий ключ.");
            }
            const chunk = new Array(k);
            for (let j = k - 1; j >= 0; j--) { chunk[j] = Number(m & 0xffn); m >>= 8n; }
            bytes.push(...chunk);
        }
        while (bytes.length && bytes[bytes.length - 1] === 0) bytes.pop(); // прибираємо доповнення
        try {
            return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
        } catch {
            throw new Error("Не вдалося відновити текст. Перевірте закритий ключ (d, n).");
        }
    }

    static parseNumbers(text, label) {
        const parts = text.trim().split(/[\s,;]+/).filter(Boolean);
        if (parts.length === 0) throw new Error(`${label} не містить жодного числа.`);
        return parts.map(p => RSACipher.toBigInt(p, label));
    }

    //  Інтерфейс CipherSystem

    /** key = { exponent: e або d, n, dataFormat: 'text' | 'numbers' } */
    validateKey(key) {
        if (!key) throw new Error("Ключ не задано.");
        const exponent = RSACipher.toBigInt(key.exponent, key.exponentLabel || 'Експонента');
        const n = RSACipher.toBigInt(key.n, 'n');
        if (n < 2n) throw new Error("Модуль n повинен бути більшим за 1.");
        return { exponent, n, dataFormat: key.dataFormat === 'numbers' ? 'numbers' : 'text' };
    }

    /** Шифрування відкритим ключем (e, n): c = m^e mod n */
    encrypt(text, key) {
        const { exponent: e, n, dataFormat } = this.validateKey(key);
        const messages = dataFormat === 'numbers'
            ? RSACipher.parseNumbers(text, 'Відкритий текст')
            : RSACipher.textToBlocks(text, n);

        return messages.map(m => {
            if (m >= n) throw new Error(`Число m = ${m} повинно бути меншим за n = ${n}.`);
            return RSACipher.modPow(m, e, n).toString();
        }).join(' ');
    }

    /** Розшифрування закритим ключем (d, n): m = c^d mod n */
    decrypt(text, key) {
        const { exponent: d, n, dataFormat } = this.validateKey(key);
        const blocks = RSACipher.parseNumbers(text, 'Шифротекст').map(c => {
            if (c >= n) throw new Error(`Блок шифротексту c = ${c} повинен бути меншим за n = ${n}.`);
            return RSACipher.modPow(c, d, n);
        });
        return dataFormat === 'numbers'
            ? blocks.map(String).join(' ')
            : RSACipher.blocksToText(blocks, n);
    }
}

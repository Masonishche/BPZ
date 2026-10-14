import { CipherSystem } from '../core/CipherSystem.js';

export class TrithemiusCipher extends CipherSystem {
    constructor() {
        super();
        this.alphabets = [
            "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ",
            "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "abcdefghijklmnopqrstuvwxyz"
        ];
    }

    validateKey(key) {
        if (!key || !key.type) throw new Error("Некоректний формат ключа");
        if (key.type === 'linear') {
            if (isNaN(key.A) || isNaN(key.B)) throw new Error("Коефіцієнти A та B мають бути числами");
        } else if (key.type === 'nonlinear') {
            if (isNaN(key.A) || isNaN(key.B) || isNaN(key.C)) throw new Error("Коефіцієнти A, B, C мають бути числами");
        } else if (key.type === 'motto') {
            if (!key.text || key.text.length === 0) throw new Error("Гасло не може бути порожнім");
        }
        return key;
    }

    // Обчислення зсуву k залежно від типу ключа та позиції p
    getShift(key, p) {
        if (key.type === 'linear') {
            return key.A * p + key.B;
        } else if (key.type === 'nonlinear') {
            return key.A * p * p + key.B * p + key.C; // Нелінійне рівняння
        } else if (key.type === 'motto') {
            const char = key.text[p % key.text.length];
            // Шукаємо індекс літери гасла в алфавітах
            for (let alphabet of this.alphabets) {
                const idx = alphabet.indexOf(char);
                if (idx !== -1) return idx;
            }
            return 0; // Якщо символ гасла не літера
        }
        return 0;
    }

    processText(text, keyParams, mode) {
        const key = this.validateKey(keyParams);
        let result = "";

        for (let i = 0; i < text.length; i++) {
            const char = text[i];
            let processedChar = char;

            for (let alphabet of this.alphabets) {
                const index = alphabet.indexOf(char);
                if (index !== -1) {
                    const n = alphabet.length;
                    const k = this.getShift(key, i); // p = i (позиція символу в тексті)
                    const shift = ((k % n) + n) % n;

                    let newIndex;
                    if (mode === 'encrypt') {
                        newIndex = (index + shift) % n;
                    } else {
                        newIndex = (index - shift + n) % n;
                    }
                    processedChar = alphabet[newIndex];
                    break;
                }
            }
            result += processedChar;
        }
        return result;
    }

    encrypt(text, key) { return this.processText(text, key, 'encrypt'); }
    decrypt(text, key) { return this.processText(text, key, 'decrypt'); }
}
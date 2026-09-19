import { CipherSystem } from '../core/CipherSystem.js';

/**
 * Клас Шифру Цезаря.
 * Підтримує шифрування українською та англійською мовами
 */
export class CaesarCipher extends CipherSystem {
    constructor() {
        super();
        this.ukrUpper = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ";
        this.ukrLower = "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя";
        this.engUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        this.engLower = "abcdefghijklmnopqrstuvwxyz";
        this.alphabets = [this.ukrUpper, this.ukrLower, this.engUpper, this.engLower];
    }

    validateKey(key) {
        const k = parseInt(key, 10);
        if (isNaN(k)) {
            throw new Error("Помилка: Ключ для шифру Цезаря має бути цілим числом!");
        }
        return k;
    }

    processText(text, key, mode = 'encrypt') {
        const k = this.validateKey(key);
        let result = "";

        for (let i = 0; i < text.length; i++) {
            const char = text[i];
            let processedChar = char;

            for (let alphabet of this.alphabets) {
                const index = alphabet.indexOf(char);
                if (index !== -1) {
                    const n = alphabet.length;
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

    encrypt(text, key) {
        return this.processText(text, key, 'encrypt');
    }

    decrypt(text, key) {
        return this.processText(text, key, 'decrypt');
    }
}
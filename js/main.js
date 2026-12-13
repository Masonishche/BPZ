import { AppController } from './AppController.js';
import { CaesarCipher } from './ciphers/CaesarCipher.js';
import { TrithemiusCipher } from './ciphers/TrithemiusCipher.js';
import { BookCipher } from './ciphers/BookCipher.js';
import { DESCipher } from './ciphers/DESCipher.js';
import { RSACipher } from './ciphers/RSACipher.js';
import { RSASignature } from './ciphers/RSASignature.js';

document.addEventListener('DOMContentLoaded', () => {
    const availableCiphers = {
        caesar: new CaesarCipher(),
        trithemius: new TrithemiusCipher(),
        book: new BookCipher(),
        des: new DESCipher(),
        rsa: new RSACipher(),
        rsasign: new RSASignature()
    };
    const app = new AppController(availableCiphers);
});
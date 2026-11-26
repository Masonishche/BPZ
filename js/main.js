import { AppController } from './AppController.js';
import { CaesarCipher } from './ciphers/CaesarCipher.js';
import { TrithemiusCipher } from './ciphers/TrithemiusCipher.js';
import { BookCipher } from './ciphers/BookCipher.js';
import { DESCipher } from './ciphers/DESCipher.js';
import { RSACipher } from './ciphers/RSACipher.js';

document.addEventListener('DOMContentLoaded', () => {
    const availableCiphers = {
        caesar: new CaesarCipher(),
        trithemius: new TrithemiusCipher(),
        book: new BookCipher(),
        des: new DESCipher(),
        rsa: new RSACipher()
    };
    const app = new AppController(availableCiphers);
});

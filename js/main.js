import { AppController } from './AppController.js';
import { CaesarCipher } from './ciphers/CaesarCipher.js';
import { TrithemiusCipher } from './ciphers/TrithemiusCipher.js';
import { BookCipher } from './ciphers/BookCipher.js';

document.addEventListener('DOMContentLoaded', () => {
    const availableCiphers = {
        caesar: new CaesarCipher(),
        trithemius: new TrithemiusCipher(),
        book: new BookCipher()
    };
    const app = new AppController(availableCiphers);
});
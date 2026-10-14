import { AppController } from './AppController.js';
import { CaesarCipher } from './ciphers/CaesarCipher.js';
import { TrithemiusCipher } from './ciphers/TrithemiusCipher.js';

document.addEventListener('DOMContentLoaded', () => {
    const availableCiphers = {
        caesar: new CaesarCipher(),
        trithemius: new TrithemiusCipher()
    };
    
    const app = new AppController(availableCiphers);
});
import { AppController } from './AppController.js';
import { CaesarCipher } from './ciphers/CaesarCipher.js';

document.addEventListener('DOMContentLoaded', () => {
    const currentCipher = new CaesarCipher();
    
    const app = new AppController(currentCipher);
});
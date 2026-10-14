import { CipherSystem } from '../core/CipherSystem.js';

export class BookCipher extends CipherSystem {
    validateKey(key) {
        if (!key || !key.poem || key.poem.trim() === "") {
            throw new Error("Текст вірша (ключ) не може бути порожнім.");
        }
        const cols = parseInt(key.cols, 10);
        const rows = parseInt(key.rows, 10);
        if (isNaN(cols) || cols < 1 || isNaN(rows) || rows < 1) {
            throw new Error("Розміри сітки повинні бути додатними числами.");
        }
        return { poem: this.cleanGridText(key.poem), cols, rows };
    }

    cleanGridText(text) {
        return text.toUpperCase().replace(/[^А-ЯІЇЄҐA-Z]/g, '');
    }

    buildGrid(validKey) {
        const grid = [];
        const charMap = {};
        let charIndex = 0;

        for (let r = 0; r < validKey.rows; r++) {
            const row = [];
            for (let c = 0; c < validKey.cols; c++) {
                if (charIndex < validKey.poem.length) {
                    const char = validKey.poem[charIndex];
                    row.push(char);
                    
                    if (!charMap[char]) charMap[char] = [];
                    charMap[char].push(`${r + 1}/${c + 1}`); 
                    
                    charIndex++;
                } else {
                    row.push('');
                }
            }
            grid.push(row); 
        }
        return { grid, charMap };
    }

    encrypt(text, keyParams) {
        const key = this.validateKey(keyParams);
        const { charMap } = this.buildGrid(key);
        
        let result = [];
        for (let i = 0; i < text.length; i++) {
            const char = text[i];
            const upperChar = char.toUpperCase();
            
            if (/[А-ЯІЇЄҐA-Z]/i.test(char)) {
                if (charMap[upperChar] && charMap[upperChar].length > 0) {
                    const coords = charMap[upperChar];
                    const randomCoord = coords[Math.floor(Math.random() * coords.length)];
                    
                    const caseMarker = (char === upperChar) ? "!" : "";
                    result.push(`${caseMarker}${randomCoord}`);
                } else {
                    result.push(`?${char}?`);
                }
            } else {
                result.push(`[${char}]`);
            }
        }
        return result.join(", "); 
    }

    decrypt(text, keyParams) {
        const key = this.validateKey(keyParams);
        const { grid } = this.buildGrid(key);
        
        const codes = text.split(',').map(c => c.trim()).filter(c => c.length > 0);
        let result = "";

        for (let code of codes) {
            if (code.startsWith('[') && code.endsWith(']')) {
                result += code.slice(1, -1);
                continue;
            }

            let isUpper = false;
            if (code.startsWith('!')) {
                isUpper = true;
                code = code.substring(1);
            }

            if (code.includes('/')) {
                const [r, c] = code.split('/');
                const rowIndex = parseInt(r, 10) - 1;
                const colIndex = parseInt(c, 10) - 1;
                
                if (rowIndex >= 0 && rowIndex < key.rows && colIndex >= 0 && colIndex < key.cols) {
                    const letter = grid[rowIndex][colIndex] || "";
                    result += isUpper ? letter : letter.toLowerCase();
                }
            } else {
                result += code.replace(/\?/g, ''); 
            }
        }
        return result;
    }
}
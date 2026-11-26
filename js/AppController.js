/**
 * Клас-контролер.
 * Відповідає за зв'язок між HTML-інтерфейсом та алгоритмом шифрування.
 * Підтримує перемикання між кількома алгоритмами.
 */
import { DESCipher } from './ciphers/DESCipher.js';

export class AppController {
    constructor(ciphers) {
        this.ciphers = ciphers;
        this.currentAlgorithm = 'caesar';
        
        this.initDOM();
        this.attachEvents();
        this.updateAlgorithmUI();
    }

    initDOM() {
        this.els = {
            input: document.getElementById('inputText'),
            output: document.getElementById('outputText'),
            fileInput: document.getElementById('fileInput'),
            btnNew: document.getElementById('btnNew'),
            btnSave: document.getElementById('btnSave'),
            btnPrint: document.getElementById('btnPrint'),
            btnAbout: document.getElementById('btnAbout'),
            btnExit: document.getElementById('btnExit'),
            btnEncrypt: document.getElementById('btnEncrypt'),
            btnDecrypt: document.getElementById('btnDecrypt'),
            appContainer: document.getElementById('appContainer'),
            
            algorithmSelect: document.getElementById('algorithmSelect'),
            caesarSettings: document.getElementById('caesarSettings'),
            trithemiusSettings: document.getElementById('trithemiusSettings'),
            keyType: document.getElementById('keyType'),
            bookSettings: document.getElementById('bookSettings'),

            // Лабораторна 4: DES
            desSettings: document.getElementById('desSettings'),
            symMode: document.getElementById('symMode'),
            symOutputFormat: document.getElementById('symOutputFormat'),
            symKey: document.getElementById('symKey'),
            symKeyFormat: document.getElementById('symKeyFormat'),
            symIv: document.getElementById('symIv'),
            symIvFormat: document.getElementById('symIvFormat'),
            symIvField: document.getElementById('symIvField'),
            symInfo: document.getElementById('symInfo'),
            btnGenerateKey: document.getElementById('btnGenerateKey')
        };
    }

    attachEvents() {
        this.els.btnNew.addEventListener('click', () => this.createNew());
        this.els.fileInput.addEventListener('change', (e) => this.openFile(e));
        this.els.btnSave.addEventListener('click', () => this.saveFile());
        this.els.btnPrint.addEventListener('click', () => window.print());
        this.els.btnAbout.addEventListener('click', () => this.showAbout());
        this.els.btnExit.addEventListener('click', () => this.exitSystem());

        this.els.btnEncrypt.addEventListener('click', () => this.processData('encrypt'));
        this.els.btnDecrypt.addEventListener('click', () => this.processData('decrypt'));

        // Перемикання алгоритмів
        this.els.algorithmSelect.addEventListener('change', (e) => {
            this.currentAlgorithm = e.target.value;
            this.updateAlgorithmUI();
        });

        this.els.keyType.addEventListener('change', (e) => {
            document.getElementById('linearInputs').style.display = 'none';
            document.getElementById('nonlinearInputs').style.display = 'none';
            document.getElementById('mottoInputs').style.display = 'none';

            if (e.target.value === 'linear') document.getElementById('linearInputs').style.display = 'flex';
            if (e.target.value === 'nonlinear') document.getElementById('nonlinearInputs').style.display = 'flex';
            if (e.target.value === 'motto') document.getElementById('mottoInputs').style.display = 'flex';
        });

        // Лабораторна 4: події блоку DES
        if (this.els.desSettings) {
            this.els.symMode.addEventListener('change', () => this.updateSymmetricInfo());
            this.els.btnGenerateKey.addEventListener('click', () => {
                const gen = DESCipher.generate();
                this.els.symKey.value = gen.key;
                this.els.symIv.value = gen.iv;
                this.els.symKeyFormat.value = 'hex';
                this.els.symIvFormat.value = 'hex';
            });
        }
    }

    /** Підказка про розміри ключа/блоку та блокування IV для режиму ECB */
    updateSymmetricInfo() {
        const isEcb = this.els.symMode.value === 'ECB';
        this.els.symInfo.textContent =
            `DES: блок ${DESCipher.BLOCK_SIZE} байт, ключ ${DESCipher.KEY_SIZE} байт` +
            (isEcb ? ' · ECB не використовує IV' : `, IV ${DESCipher.BLOCK_SIZE} байт`);
        this.els.symIv.disabled = isEcb;
        this.els.symIvFormat.disabled = isEcb;
        this.els.symIvField.classList.toggle('is-disabled', isEcb);
    }

    updateAlgorithmUI() {
        this.els.caesarSettings.style.display = 'none';
        this.els.trithemiusSettings.style.display = 'none';
        if (this.els.bookSettings) this.els.bookSettings.style.display = 'none';
        if (this.els.desSettings) this.els.desSettings.style.display = 'none';

        if (this.currentAlgorithm === 'caesar') {
            this.els.caesarSettings.style.display = 'flex';
        } else if (this.currentAlgorithm === 'trithemius') {
            this.els.trithemiusSettings.style.display = 'flex';
        } else if (this.currentAlgorithm === 'book' && this.els.bookSettings) {
            this.els.bookSettings.style.display = 'flex';
        } else if (this.currentAlgorithm === 'des' && this.els.desSettings) {
            this.els.desSettings.style.display = 'grid';
            this.updateSymmetricInfo();
        }
    }

    processData(action) {
        const text = this.els.input.value;
        if (!text) {
            alert("Будь ласка, введіть текст або відкрийте файл.");
            return;
        }

        let keyParam;

        if (this.currentAlgorithm === 'caesar') {
            keyParam = document.getElementById('cipherKey').value;
        } 
        else if (this.currentAlgorithm === 'trithemius') {
            const type = this.els.keyType.value;
            keyParam = { type: type };
            
            if (type === 'linear') {
                keyParam.A = parseInt(document.getElementById('linA').value, 10);
                keyParam.B = parseInt(document.getElementById('linB').value, 10);
            } else if (type === 'nonlinear') {
                keyParam.A = parseInt(document.getElementById('nonA').value, 10);
                keyParam.B = parseInt(document.getElementById('nonB').value, 10);
                keyParam.C = parseInt(document.getElementById('nonC').value, 10);
            } else if (type === 'motto') {
                keyParam.text = document.getElementById('mottoText').value;
            }
        }
        else if (this.currentAlgorithm === 'book') {
            keyParam = {
                poem: document.getElementById('poemText').value,
                cols: document.getElementById('gridCols').value,
                rows: document.getElementById('gridRows').value
            };
        }
        else if (this.currentAlgorithm === 'des') {
            keyParam = {
                mode: this.els.symMode.value,
                key: this.els.symKey.value,
                keyFormat: this.els.symKeyFormat.value,
                iv: this.els.symIv.value,
                ivFormat: this.els.symIvFormat.value,
                outputFormat: this.els.symOutputFormat.value
            };
        }

        try {
            const activeCipher = this.ciphers[this.currentAlgorithm];
            let result = action === 'encrypt' 
                ? activeCipher.encrypt(text, keyParam) 
                : activeCipher.decrypt(text, keyParam);
                
            this.els.output.value = result;
        } catch (error) {
            alert(error.message);
        }
    }

    createNew() {
        if (confirm("Створити новий файл? Всі незбережені дані будуть втрачені.")) {
            this.els.input.value = '';
            this.els.output.value = '';
            this.els.fileInput.value = '';
        }
    }

    openFile(event) {
        const file = event.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = (e) => {
            this.els.input.value = e.target.result;
            this.els.output.value = '';
        };
        reader.readAsText(file);
    }

    saveFile() {
        const textToSave = this.els.output.value || this.els.input.value;
        if (!textToSave) {
            alert("Немає даних для збереження!");
            return;
        }
        const blob = new Blob([textToSave], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "cipher_result.txt";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    showAbout() {
        alert("Розробник: Студент групи ТВ-33 Чернявський Максим\nДисципліна: Безпека програмного забезпечення\nПідтримувані алгоритми: Цезар, Тритеміус, Книжковий, DES");
    }

    exitSystem() {
        if (confirm("Ви дійсно хочете вийти з системи?")) {
            this.els.appContainer.innerHTML = "<h2 style='text-align:center; padding: 50px;'>Роботу системи завершено.</h2>";
        }
    }
}

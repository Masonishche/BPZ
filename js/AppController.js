/**
 * Клас-контролер.
 * Відповідає за зв'язок між HTML-інтерфейсом та алгоритмом шифрування.
 * Цей файл ви не будете змінювати у майбутніх лабораторних.
 */
export class AppController {
    constructor(cipherInstance) {
        this.cipher = cipherInstance;
        this.initDOM();
        this.attachEvents();
    }

    initDOM() {
        this.els = {
            input: document.getElementById('inputText'),
            output: document.getElementById('outputText'),
            key: document.getElementById('cipherKey'),
            fileInput: document.getElementById('fileInput'),
            btnNew: document.getElementById('btnNew'),
            btnSave: document.getElementById('btnSave'),
            btnPrint: document.getElementById('btnPrint'),
            btnAbout: document.getElementById('btnAbout'),
            btnExit: document.getElementById('btnExit'),
            btnEncrypt: document.getElementById('btnEncrypt'),
            btnDecrypt: document.getElementById('btnDecrypt'),
            appContainer: document.getElementById('appContainer')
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
        alert("Розробник: Студент групи ТВ-33 Чернявський Максим\nДисципліна: Безпека програмного забезпечення\nПоточний алгоритм: " + this.cipher.constructor.name);
    }

    exitSystem() {
        if (confirm("Ви дійсно хочете вийти з системи?")) {
            this.els.appContainer.innerHTML = "<h2 style='text-align:center; padding: 50px;'>Роботу системи завершено.</h2>";
        }
    }

    processData(action) {
        const text = this.els.input.value;
        const key = this.els.key.value;
        
        if (!text) {
            alert("Будь ласка, введіть текст або відкрийте файл.");
            return;
        }

        try {
            let result;
            if (action === 'encrypt') {
                result = this.cipher.encrypt(text, key);
            } else {
                result = this.cipher.decrypt(text, key);
            }
            this.els.output.value = result;
        } catch (error) {
            alert(error.message);
        }
    }
}
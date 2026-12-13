/**
 * Клас-контролер.
 * Відповідає за зв'язок між HTML-інтерфейсом та алгоритмом шифрування.
 * Підтримує перемикання між кількома алгоритмами.
 */
import { DESCipher } from './ciphers/DESCipher.js';
import { RSACipher } from './ciphers/RSACipher.js';
import { RSASignature } from './ciphers/RSASignature.js';

export class AppController {
    constructor(ciphers) {
        this.ciphers = ciphers;
        this.currentAlgorithm = 'caesar';
        
        this.initDOM();
        this.attachEvents();
        this.attachRsaEvents();
        this.attachSignatureEvents();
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
            btnGenerateKey: document.getElementById('btnGenerateKey'),

            // Лабораторна 5: RSA
            rsaSettings: document.getElementById('rsaSettings'),
            rsaDataFormat: document.getElementById('rsaDataFormat'),
            rsaN: document.getElementById('rsaN'),
            rsaE: document.getElementById('rsaE'),
            rsaD: document.getElementById('rsaD'),
            rsaInfo: document.getElementById('rsaInfo'),
            btnRsaKeys: document.getElementById('btnRsaKeys'),
            rsaKeyDialog: document.getElementById('rsaKeyDialog'),
            rsaP: document.getElementById('rsaP'),
            rsaQ: document.getElementById('rsaQ'),
            rsaEInput: document.getElementById('rsaEInput'),
            rsaBits: document.getElementById('rsaBits'),
            btnRsaCalc: document.getElementById('btnRsaCalc'),
            btnRsaRandom: document.getElementById('btnRsaRandom'),
            btnRsaApply: document.getElementById('btnRsaApply'),
            btnRsaClose: document.getElementById('btnRsaClose'),
            rsaResult: document.getElementById('rsaResult'),

            // Лабораторна 6: ЕЦП RSA
            sigSettings: document.getElementById('sigSettings'),
            sigFormat: document.getElementById('sigFormat'),
            sigPrivateStatus: document.getElementById('sigPrivateStatus'),
            sigPublicKey: document.getElementById('sigPublicKey'),
            sigSignature: document.getElementById('sigSignature'),
            btnSigKeys: document.getElementById('btnSigKeys'),
            sigKeyDialog: document.getElementById('sigKeyDialog'),
            btnSigClose: document.getElementById('btnSigClose'),
            sigBits: document.getElementById('sigBits'),
            btnSigGenerate: document.getElementById('btnSigGenerate'),
            sigImportXml: document.getElementById('sigImportXml'),
            btnSigExample: document.getElementById('btnSigExample'),
            btnSigImport: document.getElementById('btnSigImport'),
            sigResult: document.getElementById('sigResult'),
            btnSigApply: document.getElementById('btnSigApply'),
            inputLabel: document.querySelector('label[for="inputText"]'),
            outputLabel: document.querySelector('label[for="outputText"]')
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

    /* ================= Лабораторна 5: RSA ================= */

    attachRsaEvents() {
        if (!this.els.rsaSettings) return;
        this.rsaPendingKeys = null;

        this.els.btnRsaKeys.addEventListener('click', () => this.els.rsaKeyDialog.showModal());
        this.els.btnRsaClose.addEventListener('click', () => this.els.rsaKeyDialog.close());
        this.els.btnRsaCalc.addEventListener('click', () => this.rsaCalculateKeys());
        this.els.btnRsaRandom.addEventListener('click', () => this.rsaGenerateKeys());
        this.els.btnRsaApply.addEventListener('click', () => this.rsaApplyKeys());
        [this.els.rsaN, this.els.rsaE, this.els.rsaD, this.els.rsaDataFormat]
            .forEach(el => el.addEventListener('input', () => this.updateRsaInfo()));
    }

    /** Обчислення ключів із введених p, q, e */
    rsaCalculateKeys() {
        try {
            const keys = RSACipher.buildKeyPair(this.els.rsaP.value, this.els.rsaQ.value, this.els.rsaEInput.value);
            this.showRsaResult(keys);
        } catch (error) {
            this.showRsaError(error.message);
        }
    }

    /** Генерація випадкової пари ключів заданої довжини */
    rsaGenerateKeys() {
        const keys = RSACipher.generateKeyPair(parseInt(this.els.rsaBits.value, 10));
        this.els.rsaP.value = keys.p.toString();
        this.els.rsaQ.value = keys.q.toString();
        this.els.rsaEInput.value = keys.e.toString();
        this.showRsaResult(keys);
    }

    showRsaResult(keys) {
        this.rsaPendingKeys = keys;
        this.els.btnRsaApply.disabled = false;

        const rows = [
            ['p', 'перше просте число', keys.p],
            ['q', 'друге просте число', keys.q],
            ['n = p · q', 'модуль', keys.n],
            ['φ(n) = (p − 1)(q − 1)', 'функція Ейлера', keys.phi],
            ['e', 'відкрита експонента, НСД(e, φ(n)) = 1', keys.e],
            ['d = e⁻¹ mod φ(n)', 'закрита експонента, d · e ≡ 1 (mod φ(n))', keys.d]
        ];
        const table = document.createElement('table');
        table.className = 'rsa-table';
        for (const [name, hint, value] of rows) {
            const tr = table.insertRow();
            const th = document.createElement('th');
            th.textContent = name;
            const small = document.createElement('small');
            small.textContent = hint;
            th.appendChild(small);
            tr.appendChild(th);
            const td = tr.insertCell();
            td.textContent = value.toString();
        }

        const keysBox = document.createElement('div');
        keysBox.className = 'rsa-keys';
        const pub = document.createElement('div');
        pub.className = 'rsa-key rsa-key-public';
        pub.innerHTML = '<strong>Відкритий ключ (e, n)</strong>';
        pub.append(document.createElement('br'), `(${keys.e}, ${keys.n})`);
        const priv = document.createElement('div');
        priv.className = 'rsa-key rsa-key-private';
        priv.innerHTML = '<strong>Закритий ключ (d, n)</strong>';
        priv.append(document.createElement('br'), `(${keys.d}, ${keys.n})`);
        keysBox.append(pub, priv);

        this.els.rsaResult.replaceChildren(table, keysBox);
    }

    showRsaError(message) {
        this.rsaPendingKeys = null;
        this.els.btnRsaApply.disabled = true;
        const p = document.createElement('p');
        p.className = 'rsa-error';
        p.textContent = message;
        this.els.rsaResult.replaceChildren(p);
    }

    /** Перенесення сформованих ключів в основне вікно */
    rsaApplyKeys() {
        if (!this.rsaPendingKeys) return;
        this.els.rsaN.value = this.rsaPendingKeys.n.toString();
        this.els.rsaE.value = this.rsaPendingKeys.e.toString();
        this.els.rsaD.value = this.rsaPendingKeys.d.toString();
        this.els.rsaKeyDialog.close();
        this.updateRsaInfo();
    }

    updateRsaInfo() {
        try {
            const n = RSACipher.toBigInt(this.els.rsaN.value, 'n');
            const bits = RSACipher.bitLength(n);
            const k = RSACipher.blockSize(n);
            const blockText = this.els.rsaDataFormat.value === 'numbers'
                ? 'кожне число m < n шифрується окремо'
                : (k > 0 ? `блок тексту: ${k} байт` : 'n замалий для тексту, оберіть «Числа»');
            this.els.rsaInfo.textContent = `n: ${bits} біт · ${blockText} · шифрування (e, n), розшифрування (d, n)`;
        } catch {
            this.els.rsaInfo.textContent = 'Введіть модуль n цілим числом';
        }
    }

    /* ================= Лабораторна 6: ЕЦП RSA ================= */

    attachSignatureEvents() {
        if (!this.els.sigSettings) return;
        this.defaultTexts = {
            encrypt: this.els.btnEncrypt.textContent,
            decrypt: this.els.btnDecrypt.textContent,
            input: this.els.inputLabel.textContent,
            output: this.els.outputLabel.textContent
        };

        // За замовчуванням завантажено ключ і підпис з чисельного прикладу методички
        this.sigPrivateKey = RSASignature.fromXml(RSASignature.EXAMPLE_KEY_XML);
        this.sigPendingKey = null;
        this.els.sigPublicKey.value = RSASignature.toXml(this.sigPrivateKey, false);
        this.els.sigSignature.value = RSASignature.EXAMPLE_SIGNATURE;
        this.updatePrivateKeyStatus();

        this.els.btnSigKeys.addEventListener('click', () => this.els.sigKeyDialog.showModal());
        this.els.btnSigClose.addEventListener('click', () => this.els.sigKeyDialog.close());
        this.els.btnSigGenerate.addEventListener('click', () => {
            this.showSignatureKey(RSASignature.generateKeyPair(parseInt(this.els.sigBits.value, 10)));
        });
        this.els.btnSigExample.addEventListener('click', () => {
            this.els.sigImportXml.value = RSASignature.EXAMPLE_KEY_XML;
        });
        this.els.btnSigImport.addEventListener('click', () => {
            try {
                this.showSignatureKey(RSASignature.fromXml(this.els.sigImportXml.value));
            } catch (error) {
                this.sigPendingKey = null;
                this.els.btnSigApply.disabled = true;
                const p = document.createElement('p');
                p.className = 'sig-error';
                p.textContent = error.message;
                this.els.sigResult.replaceChildren(p);
            }
        });
        this.els.btnSigApply.addEventListener('click', () => this.applySignatureKey());

        // Перетворення вже введеного підпису при зміні формату Base64 <-> HEX
        let previousFormat = this.els.sigFormat.value;
        this.els.sigFormat.addEventListener('change', () => {
            const cipher = this.ciphers.rsasign;
            try {
                const bytes = cipher.parseSignature(this.els.sigSignature.value, previousFormat);
                this.els.sigSignature.value = cipher.formatSignature(bytes, this.els.sigFormat.value);
            } catch { /* поле порожнє або некоректне — залишаємо як є */ }
            previousFormat = this.els.sigFormat.value;
        });
    }

    showSignatureKey(key) {
        this.sigPendingKey = key;
        this.els.btnSigApply.disabled = false;

        const rows = [
            ['Довжина ключа', `${RSACipher.bitLength(key.n)} біт`],
            ['n (модуль)', key.n.toString()],
            ['e (відкрита експонента)', key.e.toString()],
            ['d (закрита експонента)', key.d ? key.d.toString() : 'немає — ключ лише для перевірки підпису']
        ];
        const table = document.createElement('table');
        table.className = 'sig-table';
        for (const [name, value] of rows) {
            const tr = table.insertRow();
            const th = document.createElement('th');
            th.textContent = name;
            tr.appendChild(th);
            tr.insertCell().textContent = value;
        }

        const makeKeyBox = (title, cls, xml) => {
            const box = document.createElement('div');
            box.className = `sig-key ${cls}`;
            const strong = document.createElement('strong');
            strong.textContent = title;
            const area = document.createElement('textarea');
            area.readOnly = true;
            area.className = 'sig-textarea';
            area.value = xml;
            box.append(strong, area);
            return box;
        };
        const keys = document.createElement('div');
        keys.className = 'sig-keys';
        keys.append(makeKeyBox('Відкритий ключ — ToXmlString(false)', 'sig-key-public', RSASignature.toXml(key, false)));
        if (key.d) keys.append(makeKeyBox('Закритий ключ — ToXmlString(true)', 'sig-key-private', RSASignature.toXml(key, true)));

        this.els.sigResult.replaceChildren(table, keys);
    }

    applySignatureKey() {
        if (!this.sigPendingKey) return;
        this.sigPrivateKey = this.sigPendingKey.d ? this.sigPendingKey : null;
        this.els.sigPublicKey.value = RSASignature.toXml(this.sigPendingKey, false);
        this.els.sigSignature.value = '';
        this.els.sigKeyDialog.close();
        this.updatePrivateKeyStatus();
    }

    updatePrivateKeyStatus() {
        const el = this.els.sigPrivateStatus;
        if (this.sigPrivateKey) {
            el.textContent = `завантажено, ${RSACipher.bitLength(this.sigPrivateKey.n)} біт`;
            el.classList.remove('is-missing');
        } else {
            el.textContent = 'немає — підписування недоступне';
            el.classList.add('is-missing');
        }
    }

    /** Підписування (action = 'encrypt') або перевірка підпису (action = 'decrypt') */
    processSignature(action, text) {
        const cipher = this.ciphers.rsasign;
        const format = this.els.sigFormat.value;
        this.els.output.classList.remove('sig-valid', 'sig-invalid');
        try {
            if (action === 'encrypt') {
                const result = cipher.encrypt(text, { privateKey: this.sigPrivateKey, format });
                this.els.sigSignature.value = result.signature;
                this.els.output.value = result.report;
            } else {
                const publicKey = RSASignature.fromXml(this.els.sigPublicKey.value);
                const result = cipher.decrypt(text, { publicKey, signature: this.els.sigSignature.value, format });
                this.els.output.value = result.report;
                this.els.output.classList.add(result.valid ? 'sig-valid' : 'sig-invalid');
            }
        } catch (error) {
            alert(error.message);
        }
    }

    /** Підписи кнопок і полів: для ЕЦП — «Підписати / Перевірити підпис» */
    updateActionLabels() {
        if (!this.defaultTexts) return;
        const isSign = this.currentAlgorithm === 'rsasign';
        this.els.btnEncrypt.textContent = isSign ? 'Підписати' : this.defaultTexts.encrypt;
        this.els.btnDecrypt.textContent = isSign ? 'Перевірити підпис' : this.defaultTexts.decrypt;
        this.els.inputLabel.textContent = isSign ? 'Повідомлення:' : this.defaultTexts.input;
        this.els.outputLabel.textContent = isSign ? 'Результат (геш, підпис, перевірка):' : this.defaultTexts.output;
        if (!isSign) this.els.output.classList.remove('sig-valid', 'sig-invalid');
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
        if (this.els.rsaSettings) this.els.rsaSettings.style.display = 'none';
        if (this.els.sigSettings) this.els.sigSettings.style.display = 'none';
        this.updateActionLabels();

        if (this.currentAlgorithm === 'caesar') {
            this.els.caesarSettings.style.display = 'flex';
        } else if (this.currentAlgorithm === 'trithemius') {
            this.els.trithemiusSettings.style.display = 'flex';
        } else if (this.currentAlgorithm === 'book' && this.els.bookSettings) {
            this.els.bookSettings.style.display = 'flex';
        } else if (this.currentAlgorithm === 'des' && this.els.desSettings) {
            this.els.desSettings.style.display = 'grid';
            this.updateSymmetricInfo();
        } else if (this.currentAlgorithm === 'rsa' && this.els.rsaSettings) {
            this.els.rsaSettings.style.display = 'grid';
            this.updateRsaInfo();
        } else if (this.currentAlgorithm === 'rsasign' && this.els.sigSettings) {
            this.els.sigSettings.style.display = 'grid';
        }
    }

    processData(action) {
        const text = this.els.input.value;
        if (!text) {
            alert("Будь ласка, введіть текст або відкрийте файл.");
            return;
        }

        if (this.currentAlgorithm === 'rsasign') {
            this.processSignature(action, text);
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
        else if (this.currentAlgorithm === 'rsa') {
            // Шифрування — відкритим ключем (e, n), розшифрування — закритим (d, n)
            const isEncrypt = action === 'encrypt';
            keyParam = {
                exponent: isEncrypt ? this.els.rsaE.value : this.els.rsaD.value,
                exponentLabel: isEncrypt ? 'e' : 'd',
                n: this.els.rsaN.value,
                dataFormat: this.els.rsaDataFormat.value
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
        alert("Розробник: Студент групи ТВ-33 Чернявський Максим\nДисципліна: Безпека програмного забезпечення\nПідтримувані алгоритми: Цезар, Тритеміус, Книжковий, DES, RSA, ЕЦП RSA");
    }

    exitSystem() {
        if (confirm("Ви дійсно хочете вийти з системи?")) {
            this.els.appContainer.innerHTML = "<h2 style='text-align:center; padding: 50px;'>Роботу системи завершено.</h2>";
        }
    }
}
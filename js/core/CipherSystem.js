/**
 * Базовий клас для всіх криптографічних алгоритмів.
 * Визначає стандартий інтерфейс, який має реалізувати кожен шифр.
 */
export class CipherSystem {
    encrypt(text, key) {
        throw new Error("Метод encrypt() має бути реалізований у дочірньому класі.");
    }

    decrypt(text, key) {
        throw new Error("Метод decrypt() має бути реалізований у дочірньому класі.");
    }

    validateKey(key) {
        throw new Error("Метод validateKey() має бути реалізований у дочірньому класі.");
    }
}
# AES Encryption / Decryption Tool

This is a React application built with Vite that implements the Advanced Encryption Standard (AES) for data encryption and decryption. 
The implementation supports multiple key sizes, operating modes, and visualizes the intermediate steps of the cipher.

## Cryptography Concepts Explained

### What is AES?
The **Advanced Encryption Standard (AES)** is a symmetric-key block cipher. It operates on fixed-size blocks of data (128 bits or 16 bytes) at a time. The term "symmetric" means that the exact same secret key is used for both encrypting the plaintext and decrypting the ciphertext. The encryption process consists of multiple rounds of substitution and permutation transformations to securely scramble the data. The number of rounds depends directly on the length of the key used.

### AES Key Sizes: AES-128 vs AES-192 vs AES-256
AES supports three different key lengths, which determine both the security level and the number of processing rounds performed on each block:
*   **AES-128:** Uses a 128-bit key and performs **10 rounds** of encryption. It provides a standard, robust level of security suitable for most general applications.
*   **AES-192:** Uses a 192-bit key and performs **12 rounds** of encryption, providing an intermediate security level.
*   **AES-256:** Uses a 256-bit key and performs **14 rounds** of encryption. It offers the highest level of security (often required for top-secret military, government, or financial data) but is slightly more computationally intensive than AES-128 due to the extra rounds.

### Block Cipher Modes of Operation
Because AES only encrypts data in identical 128-bit (16-byte) blocks, a "mode of operation" is required to securely encrypt messages that are longer than a single block. Here are the modes supported by this implementation:

*   **ECB (Electronic Codebook):** The simplest and most straightforward mode. Each 128-bit block of plaintext is encrypted independently using the same key.
    *   *High-level trait:* Identical plaintext blocks will produce identical ciphertext blocks. This is generally considered insecure for most uses because it does not hide visual data patterns (e.g., in images) well.
*   **CBC (Cipher Block Chaining):** A highly secure and widely used mode. Each plaintext block is XORed (combined) with the previous ciphertext block before being encrypted by AES. 
    *   *High-level trait:* It requires an Initialization Vector (IV) for the first block. This chaining mechanism ensures that even if two plaintext blocks are identical, their resulting ciphertext blocks will be completely different, effectively masking all data patterns.
*   **CFB (Cipher Feedback):** This mode turns the AES block cipher into a self-synchronizing stream cipher. It encrypts the previous ciphertext block (or the IV for the first block) and XORs the resulting keystream with the current plaintext block to generate the ciphertext.
    *   *High-level trait:* Like CBC, it hides data patterns effectively. However, it operates purely using the AES *encryption* algorithm for both encrypting and decrypting data, making it useful in certain streaming or embedded scenarios.

---
*(This project was initially bootstrapped with Vite + React).*

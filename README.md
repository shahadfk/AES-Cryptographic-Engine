# AES Cryptographic Engine
A custom Java implementation of the Advanced Encryption Standard (AES)
supporting AES-128, AES-192, and AES-256. 
The AES cipher is implemented from scratch without relying on external cryptographic libraries.

## Features
- AES encryption and decryption implemented from scratch.
- Custom Rijndael S-Box and inverse S-Box.
- Finite field arithmetic over GF(2^8).
- AES key expansion and round transformations.
- ECB, CBC, and CTR modes of operation.
- PKCS#7 padding support for ECB and CBC.


## Technologies
- Java
- Cryptography
- Advanced Encryption Standard (AES)


## Project Structure
- AESCipher.java – Encryption and decryption.
- AESKeyScheduler.java – AES key expansion.
- AESState.java – AES state transformations.
- AESUtils.java – Utility operations.
- RijndaelSBox.java – S-Box implementation.
- Main.java – Execution and testing.

## Running the Project
1. Clone the repository.
2. Open the project in IntelliJ IDEA.
3. Run Main.java.


## Disclaimer
This project is intended for educational purposes
and is not recommended for production cryptographic use.
ECB mode is included for educational purposes and is not recommended for secure data encryption.

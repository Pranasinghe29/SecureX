# SecureX

SecureX is a teaching application for confidential communication using hybrid cryptography and PNG least-significant-bit steganography. It demonstrates real cryptographic primitives, strict versioned package parsing, and authenticated decryption. It is a local educational demo, not a production-reviewed messaging system.

## Problem and objectives
A normal encrypted message protects its meaning but can draw attention. SecureX wraps a fresh AES key for a recipient and hides the already encrypted package in a PNG. The receiver extracts the package, recovers the key, and sees plaintext only after AES-GCM authenticates it.

## Features and technology
Python 3, Flask, `cryptography`, Pillow, HTML/CSS/JavaScript, pytest. The app provides a responsive dashboard, sender and receiver workflow, RSA key generation/import/fingerprint inspection, SHA-256 comparison, and tamper rejection.

## Architecture
```mermaid
flowchart LR
 Browser[Sender browser] --> Flask[Flask API]
 Flask --> AES[AES-256-GCM]
 AES --> Wrap[RSA-OAEP SHA-256]
 Wrap --> Package[Versioned JSON package]
 Package --> LSB[RGB LSB embedder]
 LSB --> PNG[Stego PNG]
 PNG --> Receiver[Recipient browser]
 Receiver --> Extract[Extract and validate]
 Extract --> RSA[Private key unwrap]
 RSA --> Verify[GCM authenticate metadata and ciphertext]
 Verify --> Plaintext[Display only on success]
```

```mermaid
sequenceDiagram
 participant S as Sender
 participant R as SecureX
 participant I as Image
 participant T as Recipient
 S->>R: Message + recipient public key
 R->>R: Random AES-256 key, 96-bit nonce
 R->>R: AES-GCM encrypt with metadata as AAD
 R->>R: RSA-OAEP wrap AES key
 R->>I: Embed versioned package in RGB LSBs
 I->>T: Lossless PNG
 T->>R: PNG + encrypted private key + password
 R->>R: Extract, unwrap key, verify GCM tag
 R-->>T: Plaintext only after verification
```

## Cryptography and message workflow
For each message, the server creates a cryptographically random 32-byte AES key and 12-byte nonce. AES-256-GCM encrypts the UTF-8 message. Version, message ID, recipient fingerprint, and algorithm identifiers are canonicalized as JSON and authenticated as additional authenticated data. The 16-byte GCM tag detects changes to ciphertext or those metadata fields.

The 3072-bit RSA recipient public key wraps the AES key with RSA-OAEP using SHA-256 and MGF1-SHA-256. This hybrid design uses AES for message data and RSA to protect the short random AES key. The message package is strict JSON with version 1, identifier, fingerprint, algorithm labels, nonce, wrapped key, ciphertext, and tag. It is framed with `SECUREX1` and a 32-bit length, then embedded MSB-first using one LSB per RGB channel.

PNG is lossless: do not resize, crop, recompress, or convert the stego image to JPEG. Plain SHA-256 is a digest only; it does not prove sender identity or prevent deliberate replacement. GCM supplies authentication in the encrypted workflow.

## Key management and trust assumptions
Generate a 3072-bit RSA pair in Key Management. Public keys are PEM SubjectPublicKeyInfo; private keys use PKCS#8 PEM with the cryptography library's best available password-based encryption (currently a PBKDF2-based PKCS#8 encryption profile). Use a long unique password. Exchange public keys through a trusted channel and compare their displayed SHA-256 fingerprints. Back up the encrypted private file offline, keep its password separate, and never share it. Private keys are submitted only for the immediate local receiver request; the app does not persist or log them. The web server does see uploaded files and the entered plaintext during processing, so run locally and trust the host. Use HTTPS and a security review before any public deployment.

## Folder structure
```text
SecureX/
  app.py  crypto_utils.py  steganography.py  requirements.txt  README.md
  templates/{base,index,send,receive,keys,lab}.html
  static/css/style.css  static/js/app.js
  tests/test_securex.py
```

## Windows Command Prompt install and run
From Command Prompt, enter the project directory and install/run:
```bat
cd /d "C:\Users\vpran\Documents\Codex\2026-10-25\files-pasted-by-the-user-act\outputs\SecureX"
py -3 -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
py app.py
```
Open [http://127.0.0.1:5000](http://127.0.0.1:5000). Run automated tests with:
```bat
py -m pytest -q
```
## Demonstration guide
1. Open Key Management; generate a pair with a long password and download both files.
2. Give the public PEM to the sender. Keep the encrypted private PEM and password with the recipient.
3. In Send, choose the public PEM, enter a short message, select a PNG cover, then download the stego PNG.
4. In Receive, select the PNG and encrypted private PEM, enter its password, and extract. The message appears only after successful tag verification.
5. Try a wrong private key, password, modified package/ciphertext, or non-PNG image. The request fails without revealing plaintext.
6. In Security Lab, compare SHA-256 values; even a one-character difference changes the digest. The test suite also flips ciphertext bits and verifies rejection.

## Limitations and future enhancements
This is a single-process demonstration with no user accounts, key vault, rate limiting, CSRF protection, deployment hardening, audit, or anti-steganalysis guarantees. Image metadata is not preserved, and color-mode conversion may alter pixels. The receiver private key is held in server request memory during decryption. For production, move cryptographic operations into a vetted client-side/native component, add CSRF/rate controls, formal security review, key revocation/rotation, authenticated sender signatures, and deployment TLS. LSB embedding is detectable and payload capacity is limited to three bits per pixel; the 12 MP cap and 100 KB package limit bound input size.

## Network Security syllabus mapping
- Symmetric cryptography: AES-256-GCM encryption and nonce handling.
- Public-key cryptography: RSA keys and OAEP.
- Hybrid encryption and key distribution: public-key-wrapped session key.
- Integrity/authentication: GCM tag and authenticated metadata.
- Hashing: SHA-256 digest comparison and its limitations.
- Covert channels: LSB image steganography and capacity constraints.
- Secure key management: PEM import/export, password-protected private key, fingerprints.
- Secure application design: validation, upload limits, safe JSON parsing, generic server errors.




---

## 📸 Application Screenshots

### 1. Homepage
The main interface of SecureX.

![SecureX Homepage](screenshots/homepage.png)

### 2. Message Encryption
Interface for encrypting confidential messages.

![Encryption](screenshots/encryption.png)

### 3. Image Steganography
Hiding encrypted messages inside images using LSB steganography.

![Steganography](screenshots/steganography.png)

### 4. Message Decryption
Extracting and decrypting hidden messages.

![Decryption](screenshots/decryption.png)

### 5. RSA Key Management
Interface for managing RSA encryption keys.

![RSA Keys](screenshots/rsa-keys.png)
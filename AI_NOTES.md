# AI Notes — Honest reflection

## How AI was used

An AI assistant **scaffolded** this repository: project layout, Python modules for both approaches, shell/OpenSSL scripting for certificates, helper utilities, and the accompanying documentation (`README.md`, `DESIGN.md`, this file, `TESTING.md`). The human assignment requirements (streaming, SHA-256 verification, fail-closed temp files, mTLS vs AEAD-over-TCP, frame types, and documentation tables) drove the structure and review criteria.

## Insecure or weak patterns that were explicitly rejected

1. **AES-CBC (or any CBC mode) without a MAC, or “encrypt-then-MAC” hand-rolled composition**  
   CBC-only designs historically enabled padding-oracle classes of attacks and encouraged subtle MAC-order mistakes. This project uses **AEAD** (`ChaCha20-Poly1305`) for Approach B and **TLS’s negotiated AEAD** for Approach A.

2. **Ambiguous sentinel framing** (for example “read until newline” or “magic string `END`” inside ciphertext)  
   Sentinels complicate parsing, encourage truncation confusion, and are easy to get wrong under attacker-controlled inputs. Approach B uses **explicit length prefixes** and **typed frames** with **cryptographic verification before acting**.

3. **Disabling TLS certificate verification or broad `verify_mode=CERT_NONE`**  
   The assignment requires **verified mutual authentication** with explicit trust anchors; the code keeps **`CERT_REQUIRED`** and loads peer CA material from files — no “insecure defaults for demo” shortcuts.

## Why AEAD was chosen for Approach B

**AEAD** provides a **single well-studied API** for confidentiality and integrity with a **clear failure mode** (authentication tag mismatch → discard). It avoids composing separate confidentiality and MAC primitives (and the associated foot-guns) while mapping cleanly to a **per-frame** threat model on a **custom TCP protocol**.

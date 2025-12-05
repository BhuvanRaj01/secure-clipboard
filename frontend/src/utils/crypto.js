// --- CONSTANTS ---
// 100,000 iterations makes it very hard for hackers to brute-force the password
const PBKDF2_ITERATIONS = 100000; 
const SALT_LENGTH = 16;
const IV_LENGTH = 12; // Standard for AES-GCM
const ALGO_NAME = 'AES-GCM';

// --- HELPER FUNCTIONS ---

// Converts "Binary Data" -> "Hex String" (for sending to server)
const bufferToHex = (buffer) => {
    return Array.from(new Uint8Array(buffer))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
};

// Converts "Hex String" -> "Binary Data" (for math operations)
const hexToBuffer = (hex) => {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return bytes.buffer;
};

// --- CORE SECURITY FUNCTIONS ---

export const generateSalt = () => {
    const salt = window.crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
    return bufferToHex(salt);
};

// 1. Derive Key Encryption Key (KEK) from Password
// This is the "Slow" function that protects the password.
export const deriveKEK = async (password, saltHex) => {
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
        "raw", 
        enc.encode(password), 
        "PBKDF2", 
        false, 
        ["deriveKey"]
    );

    return window.crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: hexToBuffer(saltHex),
            iterations: PBKDF2_ITERATIONS,
            hash: "SHA-256"
        },
        keyMaterial,
        { name: ALGO_NAME, length: 256 },
        false, // KEK cannot be exported (security rule)
        ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
    );
};

// 2. Create Auth Token (Hash the KEK)
// Proves identity to server without sending the key.
export const createAuthToken = async (kek) => {
    const iv = new Uint8Array(IV_LENGTH); // Zero IV is fine for deterministic token generation
    const encryptedAuth = await window.crypto.subtle.encrypt(
        { name: ALGO_NAME, iv: iv },
        kek,
        new TextEncoder().encode("AUTH_TOKEN_GENERATION")
    );
    return bufferToHex(encryptedAuth);
};

// 3. Generate a new Data Encryption Key (DEK)
export const generateDEK = async () => {
    return window.crypto.subtle.generateKey(
        { name: ALGO_NAME, length: 256 },
        true, // This one IS extractable because we need to wrap it
        ["encrypt", "decrypt"]
    );
};

// 4. Wrap DEK (Encrypt the DEK with the KEK)
export const wrapDEK = async (kek, dek) => {
    const iv = window.crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const wrapped = await window.crypto.subtle.wrapKey(
        "raw",
        dek,
        kek,
        { name: ALGO_NAME, iv: iv }
    );
    return {
        encrypted_dek: bufferToHex(wrapped),
        iv: bufferToHex(iv)
    };
};

// 5. Unwrap DEK (Decrypt the DEK with the KEK)
export const unwrapDEK = async (kek, wrappedHex, ivHex) => {
    return window.crypto.subtle.unwrapKey(
        "raw",
        hexToBuffer(wrappedHex),
        kek,
        { name: ALGO_NAME, iv: hexToBuffer(ivHex) },
        { name: ALGO_NAME, length: 256 },
        true,
        ["encrypt", "decrypt"]
    );
};

// 6. Encrypt Content (Copy Flow)
export const encryptItem = async (dek, text) => {
    const iv = window.crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const encoded = new TextEncoder().encode(text);
    
    const encrypted = await window.crypto.subtle.encrypt(
        { name: ALGO_NAME, iv: iv },
        dek,
        encoded
    );
    
    return {
        iv: bufferToHex(iv),
        content: bufferToHex(encrypted)
    };
};

// 7. Decrypt Content (Paste Flow)
export const decryptItem = async (dek, ivHex, contentHex) => {
    try {
        const decrypted = await window.crypto.subtle.decrypt(
            { name: ALGO_NAME, iv: hexToBuffer(ivHex) },
            dek,
            hexToBuffer(contentHex)
        );
        return new TextDecoder().decode(decrypted);
    } catch (e) {
        console.error(e);
        return "⚠️ Decryption Failed (Wrong Key?)";
    }
};

// --- SHARING FUNCTIONS (Magic Links) ---

/**
 * Generates a random URL-safe key for sharing.
 * This key goes into the URL fragment (#) and NEVER creates a record on the server.
 */
export const generateShareKey = async () => {
    // Generate a random AES key
    const key = await window.crypto.subtle.generateKey(
        { name: ALGO_NAME, length: 256 },
        true,
        ["encrypt", "decrypt"]
    );
    // Export it to a format we can put in a URL (Raw Hex)
    const exported = await window.crypto.subtle.exportKey("raw", key);
    return bufferToHex(exported);
}

/**
 * Encrypts data with the Share Key.
 * Note: We pack the IV into the content string to make it a single "blob".
 * Format: IV_HEX : CIPHER_HEX
 */
export const encryptForShare = async (hexKey, text) => {
    // Import the key back from hex
    const keyBuffer = hexToBuffer(hexKey);
    const key = await window.crypto.subtle.importKey(
        "raw", keyBuffer, ALGO_NAME, false, ["encrypt"]
    );

    const iv = window.crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const encrypted = await window.crypto.subtle.encrypt(
        { name: ALGO_NAME, iv: iv },
        key,
        new TextEncoder().encode(text)
    );

    // Combine IV and Content with a separator (:)
    return bufferToHex(iv) + ":" + bufferToHex(encrypted);
}

/**
 * Decrypts the shared blob.
 */
export const decryptShare = async (hexKey, blob) => {
    try {
        const [ivHex, cipherHex] = blob.split(':');
        
        const keyBuffer = hexToBuffer(hexKey);
        const key = await window.crypto.subtle.importKey(
            "raw", keyBuffer, ALGO_NAME, false, ["decrypt"]
        );

        const decrypted = await window.crypto.subtle.decrypt(
            { name: ALGO_NAME, iv: hexToBuffer(ivHex) },
            key,
            hexToBuffer(cipherHex)
        );
        return new TextDecoder().decode(decrypted);
    } catch (e) {
        console.error(e);
        return null; // Decryption failed
    }
}
// script.js
// Get the element from DOM
const form = document.getElementById("controls");
const hInput = document.querySelector("#heading-input");
const hOutput = document.querySelector("#heading-output");
const selectEncodeOrDecode = document.getElementsByName("code");
const inputText = document.getElementById("input-text");
const outputText = document.getElementById("output-text");
const shiftKey = document.getElementById("shift-input");
const modulo = document.getElementById("mod-input");
const alphabet = document.getElementById("alphabet-input");
const letterCase = document.getElementById("letter-case");
const foreignChars = document.getElementById("foreign-chars");
const encodingType = document.getElementById("encoding-type");
const saltInput = document.getElementById("salt-input");
const useSalt = document.getElementById("use-salt");
const status = document.getElementById("status");

function updateEncodingLabels() {
    const checkedOption = Array.from(selectEncodeOrDecode).find((option) => option.checked);
    const isHashing = encodingType.value === "hash";

    if (checkedOption.value === "encode") {
        hInput.textContent = "Plaintext";
        hOutput.textContent = isHashing ? "Hash" : "Ciphertext";
    } else if (checkedOption.value === "decode") {
        hInput.textContent = isHashing ? "Hash value" : "Ciphertext";
        hOutput.textContent = isHashing ? "Plaintext (not reversible)" : "Plaintext";
    }
}

// Change the heading title and clear the content depending on whether to encode or decode
selectEncodeOrDecode.forEach((option) => {
    option.addEventListener("click", () => {
        inputText.value = "";
        outputText.textContent = "";
        updateEncodingLabels();
    });
});

encodingType.addEventListener("change", updateEncodingLabels);

function updateSaltControls() {
    const saltIsAvailable = encodingType.value === "simple";
    useSalt.disabled = !saltIsAvailable;
    saltInput.disabled = !saltIsAvailable || !useSalt.checked;

    if (!saltIsAvailable || !useSalt.checked) {
        saltInput.value = "";
        saltInput.placeholder = "Not used";
    } else {
        saltInput.placeholder = "Generated automatically";
    }
}

useSalt.addEventListener("change", updateSaltControls);
encodingType.addEventListener("change", updateSaltControls);

async function hashText(text) {
    const encoder = new TextEncoder();
    const data = encoder.encode(text);
    const hashBuffer = await crypto.subtle.digest("SHA-256", data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function generateSalt() {
    const saltBytes = new Uint8Array(4);
    crypto.getRandomValues(saltBytes);
    return Array.from(saltBytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// When the click submit it will perform caesar cipher
form.addEventListener("submit", async (event) => {
    event.preventDefault();

    // Get the value of from the DOM
    let inputTextValue = inputText.value;
    let selectedOption = Array.from(selectEncodeOrDecode).find((option) => option.checked);
    let shiftValue = parseInt(shiftKey.value);
    let moduloValue = parseInt(modulo.value);
    let alphabetValue = alphabet.value;
    let letterCaseValue = letterCase.value;
    let foreignCharsValue = foreignChars.value;
    const shouldUseSalt = useSalt.checked;

    if (encodingType.value === "hash") {
        if (selectedOption.value === "decode") {
            status.textContent = "Hash values are one-way and cannot be converted back to the original plain text.";
            outputText.textContent = "";
            return;
        }
        outputText.textContent = await hashText(inputTextValue);
        status.textContent = "";
        return;
    }

    let saltValue = "";
    if (shouldUseSalt && selectedOption.value === "encode") {
        saltInput.value = generateSalt();
        saltValue = saltInput.value;
    } else if (shouldUseSalt && inputTextValue.includes(":")) {
        const separatorIndex = inputTextValue.indexOf(":");
        saltInput.value = inputTextValue.slice(0, separatorIndex);
        saltValue = saltInput.value;
        inputTextValue = inputTextValue.slice(separatorIndex + 1);
    } else if (shouldUseSalt) {
        status.textContent = "Salted ciphertext must use the format salt:ciphertext. Turn off Use salt to decode unsalted ciphertext.";
        outputText.textContent = "";
        return;
    }

    /**
     * Applies the caesar cipher to the input text using the specified shift and modulus.
     * @param {boolean} [decode="decode"] - Whether to perform decode instead of encode.
     * @param {string} text - The input text to be encoded or decoded.
     * @param {number} shift - The shift value to apply to each character in the input text.
     * @param {number} mod - The modulus value to use for wrapping around the character set.
     * @param {string} [charset="abcdefghijklmnopqrstuvwxyz0123456789"] - The character set to use for the cipher.
     * @param {string} [foreignChars=1] - The foreign characters will be remove.
     * @returns {string} The encode or decode text.
     */
    function caesarCipher(decode, text, shift, mod, charset, foreignChars, salt) {
        const saltValue = salt
            ? Array.from(salt).reduce((sum, char) => sum + (char.toLowerCase().charCodeAt(0) - 96), 0)
            : 0;

        if (salt && charset === "abcdefghijklmnopqrstuvwxyz0123456789") {
            charset = charset.slice(0, 26);
            mod = charset.length;
        }
        const totalShift = (shift + saltValue) % mod;
        let effectiveShift = totalShift;
        if (decode == "decode") {
            effectiveShift = (-totalShift + mod) % mod;
        }

        // If foreignChars is equal to 1 then remove foreign characters
        if (foreignChars == 1) {
            text = removeForeignChars(text);
        }
        // Make the character set a lowercase
        charset = charset.toLowerCase();
        // Store the results
        let result = "";
        for (let i = 0; i < text.length; i++) {
            let char = text.charAt(i);
            // Find the index of the character in the character set, ignoring case
            const index = charset.indexOf(char.toLowerCase());
            // If the character is in the set, perform the shift operation
            if (index !== -1) {
                let newIndex = (index + effectiveShift) % mod;
                // If the new index is negative, add the modulus to wrap around to the correct position
                if (newIndex < 0) {
                    newIndex += mod;
                }
                // Convert the new character to uppercase if the original character was uppercase
                char = char === char.toLowerCase() ? charset[newIndex] : charset[newIndex].toUpperCase();
            }
            // Add the character to the result string
            result += char;
        }
        return result;
    }

    /**
     * Removes non-letter and non-digit characters from the input string.
     * @param {string} input - The input string to clean.
     * @returns {string} The input string with non-letter and non-digit characters removed.
     */
    function removeForeignChars(input) {
        // Regular expression to match non-letter and non-digit characters
        const regex = /[^a-zA-Z0-9 ]/g;
        // Replace all non-letter and non-digit characters with an empty string
        return input.replace(regex, "");
    }
    // Store the caesarCipher function text output
    let cipherOutput = caesarCipher(selectedOption.value, inputTextValue, shiftValue, moduloValue, alphabetValue, foreignCharsValue, saltValue);
    // Change the letters to lowercase
    if (letterCaseValue == 2) {
        cipherOutput = cipherOutput.toLowerCase();
    }
    // Change the letters to uppercase
    else if (letterCaseValue == 3) {
        cipherOutput = cipherOutput.toUpperCase();
    }
    // Show the ouput in the ouput textarea 
    outputText.textContent = selectedOption.value === "encode"
        ? (shouldUseSalt ? `${saltValue}:${cipherOutput}` : cipherOutput)
        : cipherOutput;
    status.textContent = "";
});

updateEncodingLabels();
updateSaltControls();

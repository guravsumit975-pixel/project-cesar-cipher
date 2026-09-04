"""Python implementation of the Caesar cipher app."""

from __future__ import annotations

import hashlib
import re
import secrets
from typing import Literal


def caesar_cipher(
    text: str,
    shift: int,
    mode: Literal["encode", "decode"] = "encode",
    alphabet: str = "abcdefghijklmnopqrstuvwxyz0123456789",
    modulo: int | None = None,
    letter_case: Literal["maintain", "lower", "upper"] = "maintain",
    foreign_chars: Literal["remove", "ignore"] = "ignore",
    salt: str | None = None,
) -> str:
    """Encode or decode text using a Caesar-style shift over a custom alphabet."""
    if modulo is None:
        modulo = len(alphabet)

    salt_value = sum((ord(ch.lower()) - ord("a") + 1) for ch in salt) if salt else 0
    if salt and alphabet == "abcdefghijklmnopqrstuvwxyz0123456789":
        alphabet = alphabet[:26]
        modulo = len(alphabet)
    total_shift = (shift + salt_value) % modulo
    effective_shift = total_shift if mode == "encode" else (-total_shift) % modulo

    working_text = text
    if foreign_chars == "remove":
        working_text = re.sub(r"[^a-zA-Z0-9 ]", "", working_text)

    normalized_alphabet = alphabet.lower()
    result: list[str] = []

    for char in working_text:
        if not char.isalpha() and not char.isdigit():
            result.append(char)
            continue

        index = normalized_alphabet.find(char.lower())
        if index == -1:
            result.append(char)
            continue

        shifted_index = (index + effective_shift) % modulo
        shifted_char = normalized_alphabet[shifted_index]

        if char.isupper():
            shifted_char = shifted_char.upper()

        result.append(shifted_char)

    transformed = "".join(result)

    if letter_case == "lower":
        return transformed.lower()
    if letter_case == "upper":
        return transformed.upper()
    return transformed


def process_text(
    text: str,
    operation: Literal["encrypt", "decrypt", "hash"] = "encrypt",
    shift: int = 3,
    alphabet: str = "abcdefghijklmnopqrstuvwxyz0123456789",
    modulo: int | None = None,
    letter_case: Literal["maintain", "lower", "upper"] = "maintain",
    foreign_chars: Literal["remove", "ignore"] = "ignore",
    salt: str | None = None,
    use_salt: bool = True,
) -> str:
    """Process text using the selected mode: encrypt, decrypt, or hash."""
    if operation == "hash":
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    if operation == "encrypt":
        generated_salt = (salt or secrets.token_hex(4)) if use_salt else None
        encrypted_text = caesar_cipher(
            text,
            shift=shift,
            mode="encode",
            alphabet=alphabet,
            modulo=modulo,
            letter_case=letter_case,
            foreign_chars=foreign_chars,
            salt=generated_salt,
        )
        return f"{generated_salt}:{encrypted_text}" if generated_salt else encrypted_text

    if operation == "decrypt":
        if use_salt and ":" in text:
            embedded_salt, ciphertext = text.split(":", 1)
            salt = salt or embedded_salt
            text = ciphertext
        elif use_salt and salt is None:
            raise ValueError("Encrypted text must include its salt in the format salt:ciphertext")
        return caesar_cipher(
            text,
            shift=shift,
            mode="decode",
            alphabet=alphabet,
            modulo=modulo,
            letter_case=letter_case,
            foreign_chars=foreign_chars,
            salt=salt if use_salt else None,
        )

    raise ValueError(f"Unsupported operation: {operation}")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Encrypt, decrypt, or hash text.")
    parser.add_argument("text", help="Text to process")
    parser.add_argument(
        "--operation",
        choices=["encrypt", "decrypt", "hash"],
        default="encrypt",
        help="Choose the operation to perform.",
    )
    parser.add_argument("--shift", type=int, default=3, help="Shift value for Caesar cipher operations.")
    parser.add_argument("--salt", default="", help="Optional salt value for simple Caesar encryption/decryption.")
    parser.add_argument("--no-salt", action="store_true", help="Disable salting for simple Caesar encryption/decryption.")
    args = parser.parse_args()

    print(process_text(args.text, operation=args.operation, shift=args.shift, salt=args.salt or None, use_salt=not args.no_salt))

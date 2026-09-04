import pytest

from caesar_cipher import caesar_cipher, process_text


@pytest.mark.parametrize(
    "text, shift, mode, expected",
    [
        ("HELLO", 3, "encode", "KHOOR"),
        ("KHOOR", 3, "decode", "HELLO"),
        ("hello world", 3, "encode", "khoor zruog"),
    ],
)
def test_caesar_cipher_basic(text, shift, mode, expected):
    assert caesar_cipher(text, shift, mode=mode) == expected


def test_caesar_cipher_removes_foreign_chars():
    assert caesar_cipher("Hi! There?", 3, mode="encode", foreign_chars="remove") == "Kl Wkhuh"


def test_caesar_cipher_handles_case_settings():
    assert caesar_cipher("Abc", 2, mode="encode", letter_case="upper") == "CDE"
    assert caesar_cipher("CDE", 2, mode="decode", letter_case="lower") == "abc"


def test_process_text_supports_hash_mode():
    result = process_text("hello", operation="hash")
    assert result == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_process_text_supports_encrypt_mode():
    encrypted = process_text("HELLO", operation="encrypt", shift=3)
    salt, ciphertext = encrypted.split(":", 1)
    assert len(salt) == 8
    assert ciphertext != "KHOOR"
    assert process_text(encrypted, operation="decrypt", shift=3) == "HELLO"


def test_process_text_supports_salted_encryption_and_decryption():
    encrypted = process_text("HELLO", operation="encrypt", shift=3, salt="ab")
    assert encrypted.startswith("ab:")
    assert process_text(encrypted, operation="decrypt", shift=3, salt="ab") == "HELLO"


def test_process_text_supports_disabling_salt():
    encrypted = process_text("HELLO", operation="encrypt", shift=3, use_salt=False)
    assert encrypted == "KHOOR"
    assert process_text(encrypted, operation="decrypt", shift=3, use_salt=False) == "HELLO"

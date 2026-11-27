"""Text, Unicode, percent-encoding, and terminal safety helpers."""
from __future__ import annotations

import unicodedata
from typing import Iterator

_HEX_DIGITS = "0123456789abcdefABCDEF"
_UNRFC3986 = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def exact_string(value: str) -> str:
    """Return the exact builtin str value for a str or defensive str subclass input."""

    if type(value) is str:
        return value
    if not isinstance(value, str):
        raise TypeError("value must be str")
    return str.__getitem__(value, slice(None))


def is_hex_digit(char: str) -> bool:
    return len(char) == 1 and char in _HEX_DIGITS


def has_percent_triplet(value: str) -> bool:
    """Return True when value contains a syntactically valid percent triplet."""

    if not isinstance(value, str):
        return False
    index = 0
    end = len(value) - 2
    while index < end:
        if value[index] == "%" and is_hex_digit(value[index + 1]) and is_hex_digit(value[index + 2]):
            return True
        index += 1
    return False


def utf8_byte_length(value: str) -> int:
    """Return the byte length of text encoded as UTF-8.

    Lone surrogate code points are counted as three bytes so hostile Python strings
    still receive deterministic bounds before they are rejected as invalid Unicode.
    """

    if not isinstance(value, str):
        raise TypeError("value must be str")
    total = 0
    for char in value:
        code = ord(char)
        if code < 0x80:
            total += 1
        elif code < 0x800:
            total += 2
        elif code < 0x10000:
            total += 3
        else:
            total += 4
    return total


def utf8_byte_length_capped(value: str, maximum: int) -> int:
    """Return UTF-8 byte length, stopping as soon as maximum is exceeded."""

    if not isinstance(value, str):
        raise TypeError("value must be str")
    total = 0
    for char in value:
        code = ord(char)
        if code < 0x80:
            total += 1
        elif code < 0x800:
            total += 2
        elif code < 0x10000:
            total += 3
        else:
            total += 4
        if total > maximum:
            return total
    return total


def has_surrogate(value: str) -> bool:
    for char in value:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def first_surrogate_index(value: str) -> int:
    for index, char in enumerate(value):
        if 0xD800 <= ord(char) <= 0xDFFF:
            return index
    return -1


def forbidden_character_kind(char: str) -> str:
    """Classify a forbidden control, format, separator, or surrogate character."""

    code = ord(char)
    if 0xD800 <= code <= 0xDFFF:
        return "surrogate"
    if code == 0:
        return "nul"
    if code in (10, 13):
        return "crlf"
    if code <= 0x1F or 0x7F <= code <= 0x9F:
        return "control"
    if code in (0x2028, 0x2029):
        return "format"
    if unicodedata.category(char) in ("Cf", "Zl", "Zp"):
        return "format"
    return ""


def first_forbidden_character(value: str) -> tuple:
    """Return (index, character, kind) for the first forbidden character."""

    for index, char in enumerate(value):
        kind = forbidden_character_kind(char)
        if kind:
            return index, char, kind
    return -1, "", ""


def neutralize_terminal(value: object, limit: int = 240) -> str:
    """Neutralize terminal control and bidirectional characters in display text."""

    if isinstance(value, str):
        value = exact_string(value)
    else:
        value = str(value)
    output = []
    length = 0
    for char in value:
        if length >= limit:
            output.append("...")
            break
        kind = forbidden_character_kind(char)
        output.append("\ufffd" if kind else char)
        length += 1
    return "".join(output)


def decode_component_once(encoded: str, plus_as_space: bool = True) -> str:
    """Decode one query component with strict percent and UTF-8 validation.

    The function builds the exact byte stream represented by the component and
    then applies Python's strict UTF-8 decoder. This rejects truncated percent
    escapes, non-hex escapes, overlong UTF-8, encoded UTF-16 surrogates, invalid
    continuation bytes, and code points above U+10FFFF.
    """

    if not isinstance(encoded, str):
        raise TypeError("encoded component must be str")
    data = bytearray()
    index = 0
    length = len(encoded)
    while index < length:
        char = encoded[index]
        if char == "%":
            if index + 2 >= length:
                raise ValueError("truncated percent escape")
            high = encoded[index + 1]
            low = encoded[index + 2]
            if not is_hex_digit(high) or not is_hex_digit(low):
                raise ValueError("invalid percent escape")
            data.append(int(high + low, 16))
            index += 3
            continue
        if char == "+" and plus_as_space:
            data.append(0x20)
            index += 1
            continue
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate in input")
        data.extend(char.encode("utf-8", "strict"))
        index += 1
    return bytes(data).decode("utf-8", "strict")


def iter_shadow_decodings(value: str, max_layers: int = 4) -> Iterator[str]:
    """Yield additional valid percent-decoded forms for attack detection only."""

    current = value
    for _ in range(max_layers):
        if not has_percent_triplet(current):
            return
        try:
            current = decode_component_once(current, plus_as_space=False)
        except (TypeError, ValueError, UnicodeDecodeError):
            return
        yield current


def encode_rfc3986(value: str) -> str:
    """Encode one component using only RFC 3986 unreserved characters."""

    if not isinstance(value, str):
        raise TypeError("value must be str")
    raw = value.encode("utf-8", "strict")
    output = []
    for byte in raw:
        if byte in _UNRFC3986:
            output.append(chr(byte))
        else:
            output.append("%" + format(byte, "02X"))
    return "".join(output)

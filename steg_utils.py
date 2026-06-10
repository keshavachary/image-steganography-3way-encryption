# steg_utils.py
from PIL import Image
import math

def _bytes_to_bits(data: bytes):
    for byte in data:
        for i in range(8):
            yield (byte >> (7 - i)) & 1

def _bits_to_bytes(bits):
    b = 0
    count = 0
    for bit in bits:
        b = (b << 1) | bit
        count += 1
        if count == 8:
            yield b
            b = 0
            count = 0

def embed_data_in_image(cover_image_path: str, payload: bytes, output_path: str):
    img = Image.open(cover_image_path)
    img = img.convert("RGB")
    pixels = img.load()

    width, height = img.size
    num_pixels = width * height
    capacity_bits = num_pixels * 3  # 3 channels

    # Payload structure: [4 bytes length][payload bytes]
    payload_length = len(payload)
    header = payload_length.to_bytes(4, byteorder='big')
    full_payload = header + payload
    needed_bits = len(full_payload) * 8

    if needed_bits > capacity_bits:
        raise ValueError("Payload too large for given cover image.")

    bit_stream = _bytes_to_bits(full_payload)

    idx = 0
    for y in range(height):
        for x in range(width):
            if idx >= needed_bits:
                break
            r, g, b = pixels[x, y]
            # modify R
            if idx < needed_bits:
                r = (r & ~1) | next(bit_stream)
                idx += 1
            # modify G
            if idx < needed_bits:
                g = (g & ~1) | next(bit_stream)
                idx += 1
            # modify B
            if idx < needed_bits:
                b = (b & ~1) | next(bit_stream)
                idx += 1
            pixels[x, y] = (r, g, b)
        if idx >= needed_bits:
            break

    img.save(output_path, format="PNG")

def extract_data_from_image(stego_image_path: str) -> bytes:
    img = Image.open(stego_image_path)
    img = img.convert("RGB")
    pixels = img.load()

    width, height = img.size

    bits = []

    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            bits.append(r & 1)
            bits.append(g & 1)
            bits.append(b & 1)

    # First 32 bits (4 bytes) = length
    header_bits = bits[:32]
    length = int(''.join(str(bit) for bit in header_bits), 2)

    payload_bits = bits[32:32 + length * 8]
    payload_bytes = bytes(_bits_to_bytes(payload_bits))
    return payload_bytes

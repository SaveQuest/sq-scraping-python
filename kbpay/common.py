import base64
import hashlib
import os
from Crypto.Cipher import AES
from Crypto.Cipher import PKCS1_v1_5, PKCS1_OAEP
from Crypto.PublicKey import RSA

from ecdsa import SigningKey, NIST256p, VerifyingKey
from ecdsa.util import sigencode_der, sigdecode_der
from datetime import datetime


def obfscate_pin(pin: bytes, interval: int):
    return bytes([ch + interval for ch in pin])


def ecc_sign_data(key: SigningKey, data: bytes):
    return key.sign(data, hashfunc=hashlib.sha256, sigencode=sigencode_der)


def derive_ecc_key(rid: bytes, obfuscated_pin: bytes, seed: bytes):
    data = obfuscated_pin + seed + rid
    for _ in range(209):
        data = hashlib.sha256(data).digest()

    w = int.from_bytes(data, "big")
    data = int.to_bytes(w | (1 << 255), 32, "big")

    private_key = SigningKey.from_string(data, curve=NIST256p)
    return private_key


def hash_pin(obf_pin: bytes):
    for i in range(10):
        obf_pin = hashlib.sha256(obf_pin).digest()
    return obf_pin


def encrypt_pin(key: bytes, obf_pin: bytes):
    aes = AES.new(key, mode=AES.MODE_CBC, iv=b"1234567890123456")
    return aes.encrypt(obf_pin.ljust(16, b"\n"))  # pad \n


def generate_pin_rand_data():
    return os.urandom(32)


def derive_pin_key(rand_data):
    COUNT = 1  # 보통 1, 재배열을 한다면 +1씩 늘어남

    t = rand_data[(2 * COUNT + 1) % len(rand_data)]
    t += rand_data[(3 * COUNT + 1) % len(rand_data)]
    t += 1

    for i in range(t):
        rand_data = hashlib.sha256(rand_data).digest()
    return rand_data


PUBKEY = base64.b64decode(
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAjhLb3pZrbaT3PVwqoJ9GoExKVEqUVS0IM6f0pg3EfIahAYyIJ4qpQJKaLeG8nUImjvl0EPWtkmcvjpQe42p8Ciyc0SsRarWupurSET9xIk6ohvgA7jiwB0UGOHipyWPPoq6Ou6ShDGo6Bg/iZnRhZuL322ui1pniOWdnBI1z8aKQazNmx9/aykhnWMmNwhRjJeBMsfR+xhB+Q1qtbjHd20/lROvhxEUxmetUkvSFee1SnD2LQLRRm2AJwnsDkOo0IYbhWmz3LZRq8IKl97XszcRPKj4l9CIhfuPyqepeuCW+E9aOgdjUNzaza5OidPae7rF21n79adVFeMKXSHjiVQIDAQAB"
)


def get_enc_seed(seed):
    seed = (
        seed[0:8]
        + os.urandom(4)
        + seed[8:16]
        + os.urandom(4)
        + seed[16:24]
        + os.urandom(4)
        + seed[24:32]
        + os.urandom(4)
    )

    pubkey = RSA.import_key(PUBKEY)
    rsa = PKCS1_v1_5.new(key=pubkey)
    return rsa.encrypt(seed).hex()
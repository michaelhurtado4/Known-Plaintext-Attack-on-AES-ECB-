import os
import json
import sys
import time
import binascii
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def encrypt(m, key):
    cipher = AES.new(key, AES.MODE_ECB)
    m_bytes = m.encode('utf-8')  # Convert string to bytes
    # Pad the message to be a multiple of 16 bytes (block size for AES)
    padded_message = pad(m_bytes, AES.block_size)
    return cipher.encrypt(padded_message).hex()  # Convert the encrypted message to hex

def decrypt(m, key):
    cipher = AES.new(key, AES.MODE_ECB)
    m_bytes = bytes.fromhex(m)  # Convert hex to bytes
    decrypted_message = cipher.decrypt(m_bytes)
    # Unpad the decrypted message
    return unpad(decrypted_message, AES.block_size).decode('utf-8')  # Removing padding

def xor(data, key1):
  b=key1
  if type(key1) is str:
    b = bytes(key1,encoding='utf8')

  iData = int.from_bytes(data, sys.byteorder)
  iKey = int.from_bytes(b, sys.byteorder)
  xored = iData ^ iKey
  xored = xored.to_bytes(len(data), sys.byteorder)
  return xored

plaintext = "I am not an administrator. This cookie expires 2030-01-01......."
cipherText = '545fdfd38971fc8a98fb5e451b5be9dbdb92fb755b50426cff082d6cdb67ee4a59ee46795c07aa5bffab960fcdf2b62768116f0d74c47b5be067f321c106745d'

ciphertext_bytes = binascii.unhexlify(cipherText)[:8]
plaintext_bytes = plaintext.encode('utf-8')[:8]

# Recover the key by XORing the plaintext and ciphertext bytes
# Limit the key to 16 bytes (AES-128)
key = xor(ciphertext_bytes, plaintext_bytes)

print("Recovered key:", binascii.hexlify(key).decode())

# Encrypting a message
encrypted_message = encrypt("I am yes an admin. This cookie expires 2030-01-01.......", key)
print("Encrypted message:", encrypted_message)

# Decrypting the message
decrypted_message = decrypt(encrypted_message, key)
print("Decrypted message:", decrypted_message)

secondCipherText = 'ef7ebdc17fd52e8c6c6f95febfdc65eddb92fb755b50426cff082d6cdb67ee4a59ee46795c07aa5bffab960fcdf2b62772eb4922bbf5b83541c1c52109da1c1c'

decrypted_message2  = decrypt(secondCipherText, key)
print("Decrypted message:", decrypted_message2)


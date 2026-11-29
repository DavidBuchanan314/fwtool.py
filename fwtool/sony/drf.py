"""Decrypter for .drf-wrapped payloads (bl31 / tee-raw / wole_app) on CXD90201 devices"""

import hashlib
import hmac
import struct

try:
 from Cryptodome.Cipher import AES
except ImportError:
 from Crypto.Cipher import AES

drfMagic = b'ASBI'
scratch0_cxd90201 = bytes.fromhex('6273df40e70ebd6544b5e7a461eccda508bf6d1385cc3480ef6ced3c750e0fcf')


def isDrf(data):
 return data[:4] == drfMagic


def decryptDrf(drfData, binData, scratch0=scratch0_cxd90201):
 if not isDrf(drfData):
  return None
 key = hmac.new(scratch0, struct.pack('>I', 1) + drfData[0x28:0x58], hashlib.sha256).digest()
 cipher = AES.new(key, AES.MODE_GCM, nonce=drfData[0x18:0x24])
 try:
  return cipher.decrypt_and_verify(binData, drfData[0x98:0xa8])
 except ValueError:
  return None

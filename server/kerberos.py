"""Quazal's Kerberos-style tickets.

The client derives its key from the account password by hashing it with MD5
65000 + (pid % 1024) times. "Encryption" is RC4 followed by an HMAC-MD5 of the
ciphertext. A ticket handed out by Login / RequestTicket decrypts to:

    session key (16 bytes) | u32 secure server pid | Buffer ticket

The inner ticket is opaque to the client; it hands it back to the secure server
when connecting, so a random id is enough to look the session up again.
"""
import hashlib
import hmac
import os
import struct

from prudp import RC4

SECURE_PID = 2
SESSION_KEY_SIZE = 16


def derive_key(password, pid):
    key = password.encode() if isinstance(password, str) else password
    for _ in range(65000 + pid % 1024):
        key = hashlib.md5(key).digest()
    return key


def kerberos_encrypt(key, data):
    encrypted = RC4(key).crypt(data)
    return encrypted + hmac.new(key, encrypted, hashlib.md5).digest()


def kerberos_decrypt(key, data):
    encrypted, mac = data[:-16], data[-16:]
    valid = hmac.compare_digest(hmac.new(key, encrypted, hashlib.md5).digest(), mac)
    return RC4(key).crypt(encrypted), valid


class TicketStore:
    def __init__(self):
        self.sessions = {}                # ticket id -> (user pid, session key)

    def issue(self, user_pid, user_key):
        ticket_id = os.urandom(8)
        session_key = os.urandom(SESSION_KEY_SIZE)
        self.sessions[ticket_id] = (user_pid, session_key)
        body = session_key + struct.pack("<II", SECURE_PID, len(ticket_id)) + ticket_id
        return kerberos_encrypt(user_key, body)

    def lookup(self, ticket):
        return self.sessions.get(bytes(ticket))

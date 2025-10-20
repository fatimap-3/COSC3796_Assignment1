"""
client_bob.py — Bob side client:
- registers to server with username and public key
- receives encrypted session_key from Alice, decrypts with own private key, stores AES key
- receives AES-encrypted messages, decrypts and logs them
- can also initiate session and send messages (symmetric to Alice)
"""

import socket, threading, json, os
from base64 import b64encode, b64decode
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from datetime import datetime

SERVER = ('localhost', 5000)
USERNAME = "Bob"
MSG_LOG = "messages.json"

def ensure_keys(username):
    priv = f"{username}_private.pem"
    pub = f"{username}_public.pem"
    if not os.path.exists(priv) or not os.path.exists(pub):
        key = RSA.generate(2048)
        open(priv, "wb").write(key.export_key())
        open(pub, "wb").write(key.publickey().export_key())
        print("[*] RSA keypair generated for", username)
    else:
        print("[*] RSA keys exist for", username)

def send_json(conn, obj):
    conn.send((json.dumps(obj) + "\n").encode())

def log_message(direction, ciphertext, plaintext):
    entry = {
        "timestamp": datetime.utcnow().isoformat()+"Z",
        "direction": direction,
        "ciphertext": ciphertext,
        "plaintext": plaintext
    }
    if os.path.exists(MSG_LOG):
        data = json.load(open(MSG_LOG))
    else:
        data = []
    data.append(entry)
    json.dump(data, open(MSG_LOG, "w"), indent=4)

def rsa_decrypt_privkey(pem_priv_bytes, ciphertext_bytes):
    key = RSA.import_key(pem_priv_bytes)
    cipher = PKCS1_OAEP.new(key)
    return cipher.decrypt(ciphertext_bytes)

def rsa_encrypt_pubkey(pem_pub, plaintext_bytes):
    key = RSA.import_key(pem_pub.encode() if isinstance(pem_pub, str) else pem_pub)
    cipher = PKCS1_OAEP.new(key)
    return cipher.encrypt(plaintext_bytes)

def aes_encrypt(session_key, message_text):
    cipher = AES.new(session_key, AES.MODE_EAX)
    ct, tag = cipher.encrypt_and_digest(message_text.encode())
    return {
        "nonce": b64encode(cipher.nonce).decode(),
        "ciphertext": b64encode(ct).decode(),
        "tag": b64encode(tag).decode()
    }

def aes_decrypt(session_key, enc):
    nonce = b64decode(enc["nonce"])
    ct = b64decode(enc["ciphertext"])
    tag = b64decode(enc["tag"])
    cipher = AES.new(session_key, AES.MODE_EAX, nonce=nonce)
    pt = cipher.decrypt_and_verify(ct, tag)
    return pt.decode()

# state
session_keys = {}    # peer -> AES key bytes
pending_pubkey = {}

ensure_keys(USERNAME)
priv_pem = open(f"{USERNAME}_private.pem", "rb").read()
pub_pem = open(f"{USERNAME}_public.pem").read()

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(SERVER)
print(f"[Connected] to server as {USERNAME}")

# register
send_json(sock, {"type":"register", "username": USERNAME, "public_key": pub_pem})

def receiver():
    buffer = ""
    while True:
        try:
            data = sock.recv(4096).decode()
            if not data:
                print("Server disconnected")
                break
            buffer += data
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                if not line.strip(): continue
                msg = json.loads(line)
                mtype = msg.get("type")
                if mtype == "pubkey":
                    to = msg.get("to")
                    pending_pubkey[to] = msg.get("public_key")
                    print(f"[Info] Received public key for {to}")
                    continue
                if mtype == "session_key":
                    fr = msg.get("from")
                    enc_b64 = msg.get("enc_session_key")
                    print(f"\n[Encrypted Session Key] from {fr}: {enc_b64[:80]}...")
                    try:
                        dec = rsa_decrypt_privkey(priv_pem, b64decode(enc_b64))
                        session_keys[fr] = dec
                        print(f"[Session Established] AES session key stored for {fr}")
                    except Exception as e:
                        print("[!] Failed to decrypt session key:", e)
                    continue
                if mtype == "message":
                    fr = msg.get("from")
                    enc = {"nonce": msg.get("nonce"), "ciphertext": msg.get("ciphertext"), "tag": msg.get("tag")}
                    print(f"\n[Encrypted Message Received] from {fr}: {enc['ciphertext']}")
                    sk = session_keys.get(fr)
                    if not sk:
                        print("[!] No session key for", fr, "- cannot decrypt")
                    else:
                        try:
                            pt = aes_decrypt(sk, enc)
                            print("[Decrypted]:", pt)
                            log_message("received", enc["ciphertext"], pt)
                        except Exception as e:
                            print("[!] AES decrypt failed:", e)
                    continue
                if mtype == "error":
                    print("[Server Error]:", msg.get("message"))
                    continue
                print("[Receiver] Unknown type:", mtype)
        except Exception as e:
            print("Receiver error:", e)
            break

threading.Thread(target=receiver, daemon=True).start()

def request_pubkey(target):
    send_json(sock, {"type":"get_pub", "from": USERNAME, "to": target})

def start_session_with(target):
    print(f"[Action] Requesting public key for {target}...")
    request_pubkey(target)
    import time
    waited=0
    while waited<5:
        if target in pending_pubkey: break
        time.sleep(0.2); waited+=0.2
    if target not in pending_pubkey:
        print("[!] Did not receive public key in time.")
        return
    pub = pending_pubkey.pop(target)
    sk = get_random_bytes(32)
    enc = rsa_encrypt_pubkey(pub, sk)
    enc_b64 = b64encode(enc).decode()
    send_json(sock, {"type":"session_key", "from": USERNAME, "to": target, "enc_session_key": enc_b64})
    session_keys[target] = sk
    print(f"[Done] Sent encrypted session key to {target} and stored session locally.")

print("\nCommands: start_session, send, exit\n")
while True:
    cmd = input("cmd: ").strip()
    if cmd == "exit":
        sock.close()
        break
    if cmd == "start_session":
        t = input("Target username: ").strip()
        start_session_with(t)
        continue
    if cmd == "send":
        t = input("Send to: ").strip()
        if t not in session_keys:
            print("[!] No session with", t, ". Use start_session first.")
            continue
        m = input("Message: ")
        enc = aes_encrypt(session_keys[t], m)
        payload = {"type":"message","from": USERNAME, "to": t,
                   "nonce": enc["nonce"], "ciphertext": enc["ciphertext"], "tag": enc["tag"]}
        send_json(sock, payload)
        log_message("sent", enc["ciphertext"], m)
        print("[Sent]")
        continue
    print("Unknown command.")

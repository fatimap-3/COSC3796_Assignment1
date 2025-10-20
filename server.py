"""
server.py — Central message router (forwards JSON messages between clients).
Protocol: JSON lines (each JSON object ends with '\n').

Supported message types:
- register: {type: "register", username: "...", public_key: "..."}
- get_pub:  {type: "get_pub", from: "...", to: "..."}
- pubkey:  {type: "pubkey", to: "...", public_key: "..."}  (server -> requester)
- session_key: {type: "session_key", from: "...", to: "...", enc_session_key: "..."}  (forwarded)
- message: {type: "message", from: "...", to: "...", nonce: "...", ciphertext: "...", tag: "..."} (forwarded)
"""

import socket, threading, json

HOST = 'localhost'
PORT = 5000

clients = {}      # username -> (conn, addr)
public_keys = {}  # username -> public_key_pem (string)

lock = threading.Lock()

def send_json(conn, obj):
    try:
        conn.send((json.dumps(obj) + "\n").encode())
    except Exception as e:
        print("send error:", e)

def handle_client(conn, addr):
    buffer = ""
    username = None
    try:
        while True:
            data = conn.recv(4096).decode()
            if not data:
                break
            buffer += data
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                if not line.strip():
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    print("[Server] Received non-json line:", line)
                    continue

                mtype = msg.get("type")
                if mtype == "register":
                    username = msg.get("username")
                    pub = msg.get("public_key")
                    if username:
                        with lock:
                            clients[username] = (conn, addr)
                            public_keys[username] = pub
                        print(f"[+] Registered {username} from {addr}")
                    else:
                        print("[!] register without username")
                    continue

                if mtype == "get_pub":
                    to_user = msg.get("to")
                    requester = msg.get("from")
                    print(f"[Server] Public key request: {requester} -> {to_user}")
                    with lock:
                        if to_user in public_keys and requester in clients:
                            pub = public_keys[to_user]
                            requester_conn, _ = clients[requester]
                            reply = {"type":"pubkey", "to": to_user, "public_key": pub}
                            send_json(requester_conn, reply)
                        else:
                            # If not found, reply with error
                            if requester in clients:
                                requester_conn, _ = clients[requester]
                                reply = {"type":"error", "message": f"public key for {to_user} not found"}
                                send_json(requester_conn, reply)
                    continue

                # Forward session_key or message types to recipient
                if mtype in ("session_key", "message"):
                    to_user = msg.get("to")
                    from_user = msg.get("from")
                    # Log ciphertexts for server console (server can't decrypt)
                    if mtype == "session_key":
                        print(f"\n[Server Log] Encrypted session key from {from_user} -> {to_user}")
                        print("enc_session_key:", msg.get("enc_session_key")[:80] + "...")
                    else:
                        print(f"\n[Server Log] Encrypted message from {from_user} -> {to_user}")
                        print("ciphertext:", msg.get("ciphertext")[:80] + "...")
                    with lock:
                        if to_user in clients:
                            dest_conn, _ = clients[to_user]
                            send_json(dest_conn, msg)
                        else:
                            print(f"[-] Recipient {to_user} not connected. Message dropped.")
                    continue

                # Unknown type
                print("[Server] Unknown message type:", mtype)
    except Exception as e:
        print("Connection handler error:", e)
    finally:
        # Cleanup
        if username:
            with lock:
                if username in clients:
                    del clients[username]
                if username in public_keys:
                    del public_keys[username]
            print(f"[-] {username} disconnected")
        conn.close()

def start_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, PORT))
    s.listen(5)
    print(f"[Server Started] Listening on {HOST}:{PORT}")
    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("Shutting down server")
    finally:
        s.close()

if __name__ == "__main__":
    start_server()

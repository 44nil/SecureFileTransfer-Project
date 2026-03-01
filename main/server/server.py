import socket
import ssl
import os
import time
import hashlib

HOST = '0.0.0.0'
PORT = 5001
STORAGE = 'storage/'
CERTFILE = 'cert.pem'
KEYFILE = 'key.pem'

# Kullanıcı adı/şifreler
USERS = {
    "admin": "1234",
    "esra": "gizlisifre"
}

os.makedirs(STORAGE, exist_ok=True)

def get_sha256(filename):
    h = hashlib.sha256()
    with open(filename, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def check_auth(auth_line):
    parts = auth_line.strip().split()
    if len(parts) != 3 or parts[0] != "AUTH":
        return False, None
    username, password = parts[1], parts[2]
    if username in USERS and USERS[username] == password:
        return True, username
    return False, None

def start_server():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=CERTFILE, keyfile=KEYFILE)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind((HOST, PORT))
        server_socket.listen(5)
        print(f"[*] Sunucu SSL ile dinliyor: {HOST}:{PORT}")

        while True:
            client_socket, addr = server_socket.accept()
            try:
                with context.wrap_socket(client_socket, server_side=True) as ssock:
                    print(f"[+] {addr} güvenli şekilde bağlandı.")

                    # 1) Önce kimlik doğrulama al
                    auth_bytes = ssock.recv(1024)
                    if not auth_bytes:
                        print("Bağlantı koptu, kimlik doğrulama alınamadı!")
                        continue
                    auth_line = auth_bytes.decode().strip()
                    print("GELEN AUTH:", auth_line)
                    ok, user = check_auth(auth_line)
                    if not ok:
                        ssock.sendall(b"ERR\n")
                        print("Kimlik doğrulama BAŞARISIZ!")
                        continue
                    else:
                        ssock.sendall(b"OK\n")
                        print(f"Kimlik doğrulama BAŞARILI: {user}")

                    # 2) Sonra dosya komutunu al
                    command_bytes = ssock.recv(1024)
                    print("GELEN KOMUT:", command_bytes)
                    if not command_bytes:
                        print("Bağlantı koptu, komut alınamadı!")
                        continue
                    command = command_bytes.decode().strip()
                    print("Komut satırı:", command)

                    # Komutun hash'li olup olmadığını kontrol et
                    parts = command.split()
                    if len(parts) == 4 and parts[0] == "UPLOAD":
                        _, filename, filesize, client_hash = parts
                    elif len(parts) == 3 and parts[0] == "UPLOAD":
                        _, filename, filesize = parts
                        client_hash = None
                    elif len(parts) == 2 and parts[0] == "DOWNLOAD":
                        _, filename = parts
                    else:
                        ssock.sendall(b"ERROR: Invalid command.")
                        continue

                    if command.startswith("UPLOAD"):
                        filesize = int(filesize)
                        with open(STORAGE + filename, "wb") as f:
                            received = 0
                            start = time.time()
                            while received < filesize:
                                data = ssock.recv(min(4096, filesize - received))
                                if not data:
                                    print(f"Dosya transferi sırasında bağlantı koptu! Alınan: {received} / {filesize} byte")
                                    break
                                f.write(data)
                                received += len(data)
                            end = time.time()
                            print(f"[+] {filename} kaydedildi ({received} / {filesize} byte).")
                            print(f"Transfer süresi: {end - start:.3f} saniye")
                            if end - start > 0:
                                print(f"Ortalama hız: {received / (end - start) / 1024:.2f} KB/s")
                        # Hash kontrolü (bütünlük)
                        if client_hash:
                            server_hash = get_sha256(STORAGE + filename)
                            print(f"İstemciden gelen hash:   {client_hash}")
                            print(f"Sunucuda hesaplanan:     {server_hash}")
                            if client_hash == server_hash:
                                print("Bütünlük kontrolü: ✅ BAŞARILI")
                            else:
                                print("Bütünlük kontrolü: ❌ HATALI!")

                    elif command.startswith("DOWNLOAD"):
                        try:
                            with open(STORAGE + filename, "rb") as f:
                                while True:
                                    data = f.read(4096)
                                    if not data:
                                        break
                                    ssock.sendall(data)
                            print(f"[+] {filename} gönderildi.")
                        except FileNotFoundError:
                            ssock.sendall(b"ERROR: File not found.")
                            print(f"[-] {filename} bulunamadı.")

            except Exception as e:
                import traceback
                traceback.print_exc()
                print("[-] SSL bağlantı hatası:", e)

if __name__ == "__main__":
    start_server()

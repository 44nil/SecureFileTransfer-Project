import socket
import ssl

HOST = '185.255.95.14'
PORT = 5001

context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE

try:
    print("Bağlantı kuruluyor...")
    with socket.create_connection((HOST, PORT)) as sock:
        print("Socket bağlandı!")
        with context.wrap_socket(sock, server_hostname=HOST) as ssock:
            print("SSL handshake başarılı!")
            ssock.sendall(b"hello\n")
            print("Veri gönderildi!")
except Exception as e:
    print("İstemci hata:", e)

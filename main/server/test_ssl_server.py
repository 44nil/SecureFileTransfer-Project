import socket
import ssl

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certfile='cert.pem', keyfile='key.pem')
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.bind(('0.0.0.0', 5001))
    sock.listen(5)
    with context.wrap_socket(sock, server_side=True) as ssock:
        print("SSL sunucu dinliyor...")
        conn, addr = ssock.accept()
        print("Bağlandı:", addr)
        try:
            data = conn.recv(1024)
            print("Gelen veri:", data)
            # Artık başka veri bekleme, hemen bağlantıyı kapat!
        except Exception as e:
            print("Sunucu hata:", e)
        finally:
            conn.close()
        print("Bağlantı sonlandı, hata yoksa her şey yolunda!")

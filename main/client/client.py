import tkinter as tk
from tkinter import filedialog, simpledialog, ttk
import threading
import os
import socket
import ssl
import hashlib
import time
import json
import generate_report

HOST = '185.255.95.14'
PORT_SSL = 5001
PORT_PLAIN = 5002

BG_SAND = "#778899"      # Light Slate Gray
BTN_SAND = "#C1CDCD"     # SlateGray1
FG_DARK = "#000000"      # Siyah yazı
PROGRESS_COLOR = "#2F4F4F"  # Dark Slate Gray
BTN_WIDTH = 32
BTN_HEIGHT = 3

def get_sha256(filename):
    h = hashlib.sha256()
    with open(filename, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def save_transfer_report(filename, total_bytes, duration, use_ssl):
    speed_bps = total_bytes / duration if duration > 0 else 0
    report_type = "ssl" if use_ssl else "plain"
    report_dir = "raporlar"
    os.makedirs(report_dir, exist_ok=True)
    report_path = os.path.join(report_dir, f"{report_type}.json")
    with open(report_path, "w") as f:
        json.dump({
            "file": filename,
            "size_bytes": total_bytes,
            "time_sec": duration,
            "speed_bps": speed_bps
        }, f)

def upload_file(filepath, username, password, use_ssl, log_callback, set_progress):
    if not os.path.isfile(filepath):
        log_callback("Dosya bulunamadı!")
        set_progress(0)
        return
    filesize = os.path.getsize(filepath)
    filehash = get_sha256(filepath)
    port = PORT_SSL if use_ssl else PORT_PLAIN
    try:
        log_callback(f"Bağlantı kuruluyor... ({'SSL' if use_ssl else 'Düz Socket'})")
        with socket.create_connection((HOST, port)) as sock:
            if use_ssl:
                context = ssl.create_default_context()    #SSL
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with context.wrap_socket(sock, server_hostname=HOST) as ssock:  # BAĞLANTI ŞİFRELİYE ÇEVİRİLİYOR
                    log_callback("SSL handshake başarılı!")
                    _send_data(ssock, filepath, username, password, filesize, filehash, use_ssl, log_callback, set_progress)
            else:
                _send_data(sock, filepath, username, password, filesize, filehash, use_ssl, log_callback, set_progress)
    except Exception as e:
        log_callback(f"İstemci hata: {e}")
        set_progress(0)

def _send_data(sock, filepath, username, password, filesize, filehash, use_ssl, log_callback, set_progress):
    auth_line = f"AUTH {username} {password}\n"
    sock.sendall(auth_line.encode())
    response = sock.recv(16)
    if not response or not response.startswith(b"OK"):
        log_callback("Kimlik doğrulama başarısız, işlem iptal edildi.")
        set_progress(0)
        return
    log_callback("Kimlik doğrulama başarılı!")
    komut = f"UPLOAD {os.path.basename(filepath)} {filesize} {filehash}\n"
    sock.sendall(komut.encode())
    with open(filepath, "rb") as f:
        total_sent = 0
        start = time.time()
        set_progress(0)
        block_size = 4096
        progress_update_step = 256 * 1024
        next_update = progress_update_step
        while True:
            data = f.read(block_size)
            if not data:
                break
            sock.sendall(data)
            total_sent += len(data)
            if total_sent >= next_update or total_sent == filesize:
                progress = min(int(total_sent * 100 / filesize), 100)
                set_progress(progress)
                next_update += progress_update_step
        set_progress(100)
        end = time.time()
    log_callback(f"Toplam gönderilen byte: {total_sent}")
    log_callback(f"Dosya gönderim süresi: {end - start:.3f} saniye")
    if end - start > 0:
        log_callback(f"Ortalama hız: {total_sent / (end - start) / 1024:.2f} KB/s")
    log_callback(f"Gönderilen dosyanın SHA256 hash'i: {filehash}")
    log_callback("Dosya gönderimi tamamlandı!\n")
    save_transfer_report(os.path.basename(filepath), total_sent, end - start, use_ssl)

def download_file(filename, username, password, use_ssl, log_callback, set_progress):
    port = PORT_SSL if use_ssl else PORT_PLAIN
    try:
        log_callback(f"Bağlantı kuruluyor... ({'SSL' if use_ssl else 'Düz Socket'})")
        with socket.create_connection((HOST, port)) as sock:
            if use_ssl:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with context.wrap_socket(sock, server_hostname=HOST) as ssock:
                    _recv_data(ssock, filename, username, password, log_callback, set_progress)
            else:
                _recv_data(sock, filename, username, password, log_callback, set_progress)
    except Exception as e:
        log_callback(f"İstemci hata: {e}")
        set_progress(0)

def _recv_data(sock, filename, username, password, log_callback, set_progress):
    auth_line = f"AUTH {username} {password}\n"
    sock.sendall(auth_line.encode())
    response = sock.recv(16)
    if not response or not response.startswith(b"OK"):
        log_callback("Kimlik doğrulama başarısız, işlem iptal edildi.")
        set_progress(0)
        return
    log_callback("Kimlik doğrulama başarılı!")
    komut = f"DOWNLOAD {filename}\n"
    sock.sendall(komut.encode())
    downloads_dir = "downloads"
    os.makedirs(downloads_dir, exist_ok=True)
    indirilen = os.path.join(downloads_dir, filename)
    total_received = 0
    with open(indirilen, "wb") as f:
        start = time.time()
        block_size = 4096
        progress_update_step = 256 * 1024
        next_update = progress_update_step
        while True:
            data = sock.recv(block_size)
            if not data:
                break
            if data.startswith(b"ERROR"):
                log_callback(data.decode())
                set_progress(0)
                return
            f.write(data)
            total_received += len(data)
            if total_received >= next_update:
                progress = min(int((total_received * 100) / (10 * 1024 * 1024)), 100)
                set_progress(progress)
                next_update += progress_update_step
        set_progress(100)
        end = time.time()
    log_callback(f"[+] {filename} indirildi ({total_received} byte).")
    indirilen_hash = get_sha256(indirilen)
    log_callback(f"İndirilen dosyanın SHA256 hash'i: {indirilen_hash}")
    log_callback(f"Dosya indirme süresi: {end - start:.3f} saniye")
    log_callback(f"Dosya şurada: {indirilen}")
    log_callback("İndirme tamamlandı!\n")

def main_gui():
    root = tk.Tk()
    root.title("Güvenli Dosya Transferi (Upload & Download)")

    screen_width = root.winfo_screenwidth()
    screen_height = root.winfo_screenheight()
    root.geometry(f"{screen_width}x{screen_height}+0+0")
    root.configure(bg=BG_SAND)

    style = ttk.Style()
    style.theme_use('default')
    style.configure("TProgressbar", thickness=30, troughcolor=BTN_SAND, background=PROGRESS_COLOR)

    font_bold = ("Segoe UI", 18, "bold")
    font_normal = ("Segoe UI", 16)
    entry_width = 30

    frm = tk.Frame(root, bg=BG_SAND)
    frm.pack(expand=True)

    tk.Label(frm, text="Kullanıcı Adı:", font=font_bold, bg=BG_SAND, fg="black").pack(pady=(40,5))
    entry_user = tk.Entry(frm, font=font_normal, width=entry_width, bg="white")
    entry_user.pack()

    tk.Label(frm, text="Şifre:", font=font_bold, bg=BG_SAND, fg="black").pack(pady=(20,5))
    entry_pass = tk.Entry(frm, font=font_normal, width=entry_width, show="*", bg="white")
    entry_pass.pack()

    use_ssl_var = tk.BooleanVar(value=True)
    ssl_check = tk.Checkbutton(frm, text="SSL ile Bağlan", variable=use_ssl_var,
                               font=("Segoe UI", 14, "bold"), bg=BG_SAND, fg="black", selectcolor=BG_SAND, activebackground=BG_SAND)
    ssl_check.pack(pady=20)

    progressbar = ttk.Progressbar(frm, length=screen_width//2, mode='determinate', maximum=100)
    progressbar.pack(pady=10)

    logbox = tk.Text(frm, height=16, width=screen_width//17, state="disabled", font=font_normal, bg="#F8F8F8", fg=FG_DARK, borderwidth=2, relief="ridge")
    logbox.pack(pady=15)

    def log_callback(msg):
        logbox.config(state="normal")
        logbox.insert("end", msg + "\n")
        logbox.yview("end")
        logbox.config(state="disabled")

    def set_progress(value):
        progressbar["value"] = value
        progressbar.update()

    def upload_click():
        filepath = filedialog.askopenfilename()
        if filepath:
            username = entry_user.get()
            password = entry_pass.get()
            use_ssl = use_ssl_var.get()
            threading.Thread(target=upload_file, args=(
                filepath, username, password, use_ssl, log_callback, set_progress
            ), daemon=True).start()

    def download_click():
        filename = simpledialog.askstring("İndirilecek Dosya", "Sunucudan indirilecek dosya adını girin:")
        if filename:
            username = entry_user.get()
            password = entry_pass.get()
            use_ssl = use_ssl_var.get()
            threading.Thread(target=download_file, args=(
                filename, username, password, use_ssl, log_callback, set_progress
            ), daemon=True).start()

    def run_comparison():
        log_callback("Karşılaştırma raporu oluşturuluyor...")
        try:
            generate_report.generate_and_show()
            log_callback("Karşılaştırma grafiği oluşturuldu ve gösterildi.")
        except Exception as e:
            log_callback(f"Karşılaştırma oluşturulamadı: {e}")

    btn_frame = tk.Frame(frm, bg=BG_SAND)
    btn_frame.pack(pady=(10, 0))

    btn_upload = tk.Button(btn_frame, text="Dosya Seç ve Gönder (Upload)", command=upload_click,
                           font=font_bold, width=BTN_WIDTH, height=BTN_HEIGHT, bg=BTN_SAND, fg=FG_DARK, activebackground="#B0C4DE")
    btn_upload.grid(row=0, column=0, padx=10)

    btn_download = tk.Button(btn_frame, text="Sunucudan Dosya İndir (Download)", command=download_click,
                             font=font_bold, width=BTN_WIDTH, height=BTN_HEIGHT, bg=BTN_SAND, fg=FG_DARK, activebackground="#B0C4DE")
    btn_download.grid(row=0, column=1, padx=10)

    btn_compare = tk.Button(btn_frame, text="Karşılaştırmayı Göster", command=run_comparison,
                            font=font_bold, width=BTN_WIDTH, height=BTN_HEIGHT, bg=BTN_SAND, fg=FG_DARK, activebackground="#B0C4DE")
    btn_compare.grid(row=0, column=2, padx=10)

    root.mainloop()

if __name__ == "__main__":
    main_gui()
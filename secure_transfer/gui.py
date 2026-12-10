"""Tkinter client (Turkish interface)."""

import argparse
import queue
import ssl
import threading
import time
import tkinter as tk
from tkinter import filedialog, simpledialog, ttk

from . import benchmark
from .client import Client
from .protocol import TransferError

ERRORS = {
    "login_failed": "Kullanıcı adı veya şifre hatalı.",
    "too_many_attempts": "Çok fazla hatalı deneme. Bir dakika sonra tekrar deneyin.",
    "invalid_filename": "Dosya adı geçersiz.",
    "file_not_found": "Dosya sunucuda bulunamadı.",
    "file_too_large": "Dosya izin verilen boyuttan büyük.",
    "digest_mismatch": "Bütünlük kontrolü başarısız, dosya kaydedilmedi.",
    "connection_closed": "Bağlantı yarıda kesildi.",
}


def describe(error):
    if isinstance(error, TransferError):
        return ERRORS.get(error.code, error.code)
    if isinstance(error, ssl.SSLCertVerificationError):
        return f"Sunucunun kimliği doğrulanamadı: {error.verify_message}"
    if isinstance(error, ValueError):
        return "Şifresiz bağlantı yalnızca bu bilgisayardaki sunucuyla kullanılabilir."
    return str(error)


class App:
    def __init__(self, root, args):
        self.root = root
        self.args = args
        # Tkinter is not thread-safe: workers queue updates and the main
        # thread applies them.
        self.updates = queue.Queue()

        root.title("Güvenli Dosya Transferi")
        frame = ttk.Frame(root, padding=24)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)

        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.use_tls = tk.BooleanVar(value=True)
        ttk.Label(frame, text="Kullanıcı adı").grid(row=0, column=0, sticky="w")
        ttk.Entry(frame, textvariable=self.username).grid(row=0, column=1, sticky="ew", pady=4)
        ttk.Label(frame, text="Şifre").grid(row=1, column=0, sticky="w", padx=(0, 12))
        ttk.Entry(frame, textvariable=self.password, show="•").grid(
            row=1, column=1, sticky="ew", pady=4)
        ttk.Checkbutton(frame, text="TLS ile bağlan", variable=self.use_tls).grid(
            row=2, column=1, sticky="w", pady=4)

        buttons = ttk.Frame(frame)
        buttons.grid(row=3, column=0, columnspan=2, pady=12)
        self.buttons = [
            ttk.Button(buttons, text="Dosya gönder", command=self.upload),
            ttk.Button(buttons, text="Dosya indir", command=self.download),
            ttk.Button(buttons, text="TLS / düz TCP karşılaştır", command=self.compare),
        ]
        for button in self.buttons:
            button.pack(side="left", padx=4)

        self.progress = ttk.Progressbar(frame, maximum=100)
        self.progress.grid(row=4, column=0, columnspan=2, sticky="ew")
        self.logbox = tk.Text(frame, height=14, width=80, state="disabled")
        self.logbox.grid(row=5, column=0, columnspan=2, sticky="nsew", pady=(12, 0))
        frame.rowconfigure(5, weight=1)
        self.poll()

    def poll(self):
        while not self.updates.empty():
            update = self.updates.get()
            update()
        self.root.after(50, self.poll)

    def write(self, text):
        self.logbox.config(state="normal")
        self.logbox.insert("end", text + "\n")
        self.logbox.see("end")
        self.logbox.config(state="disabled")

    def log(self, text):
        self.updates.put(lambda: self.write(text))

    def report_progress(self, done, total):
        self.updates.put(lambda: self.progress.config(value=done * 100 / total))

    def set_busy(self, busy):
        for button in self.buttons:
            button.config(state="disabled" if busy else "normal")

    def start(self, task):
        def work():
            try:
                task()
            except Exception as error:
                self.log(f"Hata: {describe(error)}")
            finally:
                self.updates.put(lambda: self.set_busy(False))

        self.set_busy(True)
        self.progress.config(value=0)
        threading.Thread(target=work, daemon=True).start()

    def client_settings(self):
        tls = self.use_tls.get()
        return dict(host=self.args.host, port=self.args.port if tls else self.args.plain_port,
                    username=self.username.get(), password=self.password.get(),
                    cafile=self.args.ca, plain=not tls)

    def upload(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        settings = self.client_settings()

        def task():
            start = time.perf_counter()
            digest = Client(**settings).upload(path, self.report_progress)
            self.log(f"Gönderildi ve doğrulandı ({time.perf_counter() - start:.2f} sn)")
            self.log(f"SHA-256: {digest}")

        self.start(task)

    def download(self):
        name = simpledialog.askstring("Dosya indir", "Sunucudaki dosya adı:")
        if not name:
            return
        settings = self.client_settings()

        def task():
            path = Client(**settings).download(name, progress=self.report_progress)
            self.log(f"İndirildi ve doğrulandı: {path}")

        self.start(task)

    def compare(self):
        def task():
            self.log("Bu bilgisayarda ölçülüyor (boyut | düz TCP | TLS | fark)...")
            for row in benchmark.run():
                self.log(benchmark.format_row(*row))

        self.start(task)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=5001)
    parser.add_argument("--plain-port", type=int, default=5002)
    parser.add_argument("--ca", help="certificate to trust (default: system CAs)")
    args = parser.parse_args()
    root = tk.Tk()
    App(root, args)
    root.mainloop()


if __name__ == "__main__":
    main()

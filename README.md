# Secure File Transfer with Encryption

This project is a secure file transfer application built with Python. It supports both SSL-encrypted and plain TCP file transfer between a client and a server, providing a graphical interface for file upload/download and performance comparison.

## 📁 Project Structure

```
networkproje/
├── main/
│   ├── client/
│   │   ├── client.py
│   │   ├── generate_report.py
│   │   ├── test_ssl_client.py
│   ├── server/
│   │   ├── server.py
│   │   ├── cert.pem
│   │   ├── key.pem
├── downloads/
│   ├── testdoc.docx
├── guvenlik.txt
├── projectvideo.mp4
```

## 🛠️ Requirements

- Python 3.x
- Libraries:
  - `socket`
  - `ssl`
  - `tkinter`
  - `matplotlib`
  - `hashlib`

## 🚀 How to Run

### Server
```bash
cd main/server
python server.py
```

### Client
```bash
cd main/client
python client.py
```

Check the box **"SSL ile Bağlan"** to enable encrypted communication.

## 📊 Performance Report

To generate the speed comparison chart:

```bash
python generate_report.py
```

This will produce a graph comparing SSL and plain TCP transfer speeds and times.

## 🔐 Security Features

- SSL/TLS encryption using self-signed certificates
- SHA-256 file hash verification
- User authentication (username/password)

## 📹 Demo

A short demo video of the application is available in `projectvideo.mp4`.

## 📄 Report

The full technical report with architecture, implementation details, screenshots, and analysis is provided in the file:
**Secure_File_Transfer_Project_Report.pdf**

## 👨‍💻 Author

This project was developed for the Networking Course Final Project – June 2025.

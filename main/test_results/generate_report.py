import os
import json
import matplotlib.pyplot as plt

def generate_and_show():
    main()

def read_data(path):
    if os.path.exists(path):
        with open(path, "r") as f:
            return json.load(f)
    return None

def main():
    # Rapor klasörü ve dosya yolları
    report_dir = "raporlar"
    ssl_path = os.path.join(report_dir, "ssl.json")
    plain_path = os.path.join(report_dir, "plain.json")

    # Klasörü oluştur (emin olmak için)
    os.makedirs(report_dir, exist_ok=True)

    # JSON verilerini oku
    ssl_data = read_data(ssl_path)
    plain_data = read_data(plain_path)

    # Veri kontrolü
    if not ssl_data or not plain_data:
        print("Eksik veri dosyası. Lütfen hem SSL hem de Plain dosya aktarımı yapın.")
        input("Çıkmak için ENTER'a bas...")
        return

    # Verilerden hız ve süre bilgilerini al
    labels = ["SSL", "Plain"]
    speeds = [ssl_data.get("speed_bps", 0), plain_data.get("speed_bps", 0)]
    times = [ssl_data.get("time_sec", 0), plain_data.get("time_sec", 0)]

    print("Veriler alındı:")
    print("SSL hız:", speeds[0], "B/s, süre:", times[0], "s")
    print("Plain hız:", speeds[1], "B/s, süre:", times[1], "s")

    # Çift y eksenli çizgi grafik
    fig, ax1 = plt.subplots(figsize=(8, 5))

    # İlk Y ekseni: hız
    color1 = 'tab:green'
    ax1.set_xlabel("Transfer Type")
    ax1.set_ylabel("Speed (Bytes/sec)", color=color1)
    ax1.plot(labels, speeds, marker='o', color=color1, label="Transfer Speed")
    for i in range(len(labels)):
        ax1.text(labels[i], speeds[i], f"{speeds[i]:.2f} B/s", ha='center', va='bottom', fontsize=9, color=color1)
    ax1.tick_params(axis='y', labelcolor=color1)

    # İkinci Y ekseni: süre
    ax2 = ax1.twinx()
    color2 = 'tab:orange'
    ax2.set_ylabel("Time (seconds)", color=color2)
    ax2.plot(labels, times, marker='s', color=color2, label="Transfer Time")
    for i in range(len(labels)):
        ax2.text(labels[i], times[i], f"{times[i]:.3f} s", ha='center', va='top', fontsize=9, color=color2)
    ax2.tick_params(axis='y', labelcolor=color2)

    plt.title("SSL vs Plain - Speed and Time Comparison (Dual Axis)")
    plt.tight_layout()

    # Grafik dosyasını kaydet
    output_path = os.path.join(report_dir, "transfer_comparison.png")
    try:
        print("PNG oluşturuluyor...")
        plt.savefig(output_path)
        plt.close()
        print(f"PNG başarıyla kaydedildi: {os.path.abspath(output_path)}")
    except Exception as e:
        print("PNG kaydedilirken hata:", e)
        input("Çıkmak için ENTER'a bas...")
        return

    # PNG dosyası gerçekten var mı?
    if os.path.exists(output_path):
        print("PNG dosyası bulundu, açılıyor...")
        try:
            os.startfile(os.path.abspath(output_path))  # Sadece Windows'ta çalışır
        except Exception as e:
            print("PNG açılırken hata oluştu:", e)
    else:
        print("Hata: PNG dosyası bulunamadı!")

    input("Grafiği görüntüledikten sonra çıkmak için ENTER'a bas...")

if __name__ == "__main__":
    main()
import os
import sys
import time
import requests
import pandas as pd
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# ==========================
#  CARGA DE VARIABLES .env
# ==========================
if getattr(sys, "frozen", False):
    # Cuando está congelado (ejecutable PyInstaller)
    BASE_DIR = Path(sys.executable).parent
else:
    # Cuando lo ejecutas como script .py
    BASE_DIR = Path(__file__).resolve().parent

ICON_PATH = BASE_DIR / "iocs.ico"

env_path = BASE_DIR / ".env"
load_dotenv(dotenv_path=env_path)

API_KEY = "ea395f185efc3bdb4a775733d05a8629c166a8e0540428fc317db6fc7c798265"
VT_BASE_URL = os.getenv("VT_VT_BASE_URL", "https://www.virustotal.com/api/v3")
SLEEP_SECONDS = int(os.getenv("VT_SLEEP_SECONDS", "15"))


def consultar_virustotal_ip(ip, api_key):
    url = f'{VT_BASE_URL}/ip_addresses/{ip}'
    headers = {"x-apikey": api_key}

    try:
        response = requests.get(url, headers=headers)

        if response.status_code == 200:
            data = response.json()
            attrs = data['data']['attributes']
            stats = attrs['last_analysis_stats']

            # 1. NOMBRE / ORGANIZACIÓN
            nombre = attrs.get('as_owner', attrs.get('network', 'Desconocido'))

            # 2. País
            country = attrs.get('country', 'N/A')

            # 3. Fecha (con timezone.utc)
            timestamp = attrs.get('last_analysis_date', 0)
            if timestamp:
                last_date = datetime.fromtimestamp(timestamp, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
            else:
                last_date = "-"

            # 4. Ratio
            malicious = stats.get('malicious', 0)
            total = sum(stats.values()) if stats else 0
            ratio_str = f"{malicious}/{total}" if total > 0 else "0/0"

            # Estado
            estado = "DETECTADO" if malicious > 0 else "LIMPIO"

            return {
                "IP": ip,
                "Nombre / Organización": nombre,
                "País": country,
                "Estado": estado,
                "Detecciones/Motores": ratio_str,
                "Último Análisis": last_date,
                "Link Reporte": f"https://www.virustotal.com/gui/ip-address/{ip}"
            }

        elif response.status_code == 404:
            return {
                "IP": ip, "Nombre / Organización": "No encontrado", "País": "-",
                "Estado": "No existe en VT", "Detecciones/Motores": "-",
                "Último Análisis": "-", "Link Reporte": "-"
            }
        else:
            return {
                "IP": ip, "Nombre / Organización": "Error", "País": "-",
                "Estado": f"Error {response.status_code}", "Detecciones/Motores": "-",
                "Último Análisis": "-", "Link Reporte": "-"
            }

    except Exception as e:
        return {
            "IP": ip, "Nombre / Organización": "Error", "País": "-",
            "Estado": "Error Conexión", "Detecciones/Motores": "-",
            "Último Análisis": "-", "Link Reporte": "-"
        }


class VTApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Analizador VirusTotal - IPs")

        # Listas de datos
        self.resultados = []

        # ----------------------------
        #   FRAME SUPERIOR (BOTONES)
        # ----------------------------
        frame_top = ttk.Frame(root, padding=10)
        frame_top.pack(fill="x")

        self.label_file = ttk.Label(frame_top, text="Ningún archivo seleccionado")
        self.label_file.pack(side="left", padx=(0, 10))

        btn_select = ttk.Button(frame_top, text="Seleccionar archivo de IPs...", command=self.seleccionar_archivo)
        btn_select.pack(side="left")

        self.btn_analizar = ttk.Button(frame_top, text="Analizar IPs", command=self.analizar_ips)
        self.btn_analizar.pack(side="left", padx=(10, 0))

        # ----------------------------
        #   ÁREA DE RESULTADOS (TEXT)
        # ----------------------------
        frame_text = ttk.Frame(root, padding=(10, 0, 10, 10))
        frame_text.pack(fill="both", expand=True)

        self.text_result = tk.Text(frame_text, wrap="none", height=20)
        self.text_result.pack(side="left", fill="both", expand=True)

        # Scrollbar vertical
        scroll_y = ttk.Scrollbar(frame_text, orient="vertical", command=self.text_result.yview)
        scroll_y.pack(side="right", fill="y")
        self.text_result.configure(yscrollcommand=scroll_y.set)

        # Scrollbar horizontal (opcional)
        scroll_x = ttk.Scrollbar(root, orient="horizontal", command=self.text_result.xview)
        scroll_x.pack(fill="x")
        self.text_result.configure(xscrollcommand=scroll_x.set)

        # ----------------------------
        #   FRAME INFERIOR (ESTADO Y GUARDAR)
        # ----------------------------
        frame_bottom = ttk.Frame(root, padding=10)
        frame_bottom.pack(fill="x")

        self.label_status = ttk.Label(frame_bottom, text="Listo.")
        self.label_status.pack(side="left")

        self.btn_guardar = ttk.Button(frame_bottom, text="Guardar CSV...", command=self.guardar_csv, state="disabled")
        self.btn_guardar.pack(side="right")

        # Mensaje si no hay API_KEY
        if not API_KEY:
            messagebox.showwarning(
                "API Key no configurada",
                "No se encontró VT_API_KEY en el archivo .env.\n"
                "Configura tu API key de VirusTotal antes de analizar."
            )

    def seleccionar_archivo(self):
        path = filedialog.askopenfilename(
            title="Selecciona un archivo .txt con IPs",
            filetypes=[("Archivos de texto", "*.txt"), ("Todos los archivos", "*.*")]
        )
        if not path:
            return

        try:
            with open(path, "r", encoding="utf-8") as f:
                ips = [line.strip() for line in f if line.strip()]

            self.label_file.config(text=path)
            self.label_status.config(text=f"{len(ips)} IPs cargadas desde archivo.")
            self.btn_analizar.config(state="normal")

            # 👇 Aquí dejamos las IPs pegadas en la ventana
            self.text_result.delete("1.0", tk.END)
            for ip in ips:
                self.text_result.insert(tk.END, ip + "\n")

        except Exception as e:
            messagebox.showerror("Error al leer archivo", f"No se pudo leer el archivo:\n{e}")

    def analizar_ips(self):
        if not API_KEY:
            messagebox.showerror(
                "API Key no configurada",
                "No se encontró VT_API_KEY en el archivo .env.\n"
                "Configura tu API key y vuelve a ejecutar."
            )
            return

        # 👇 Tomamos el contenido actual de la ventana como lista de IPs
        contenido = self.text_result.get("1.0", tk.END)
        lista_ips = [line.strip() for line in contenido.splitlines() if line.strip()]

        if not lista_ips:
            messagebox.showwarning("Sin IPs", "No hay IPs en la ventana.\nPega IPs línea por línea o carga un archivo.")
            return

        self.resultados = []

        # Limpiamos la ventana y ponemos cabecera de resultados
        self.text_result.delete("1.0", tk.END)
        header = "IP\tNombre / Organización\tPaís\tEstado\tDetecciones/Motores\tÚltimo Análisis\tLink Reporte\n"
        self.text_result.insert(tk.END, header)

        total_ips = len(lista_ips)
        self.label_status.config(text=f"Iniciando análisis de {total_ips} IPs...")
        self.root.update_idletasks()

        for i, ip in enumerate(lista_ips):
            # Filtro IPs privadas
            if ip.startswith(('192.168.', '10.', '172.16.', '127.')):
                data = {
                    "IP": ip,
                    "Nombre / Organización": "Red Local (LAN)",
                    "País": "-",
                    "Estado": "PRIVADA",
                    "Detecciones/Motores": "-",
                    "Último Análisis": "-",
                    "Link Reporte": "-"
                }
            else:
                data = consultar_virustotal_ip(ip, API_KEY)

            self.resultados.append(data)

            row = (
                f"{data['IP']}\t"
                f"{data['Nombre / Organización']}\t"
                f"{data['País']}\t"
                f"{data['Estado']}\t"
                f"{data['Detecciones/Motores']}\t"
                f"{data['Último Análisis']}\t"
                f"{data['Link Reporte']}\n"
            )
            self.text_result.insert(tk.END, row)
            self.text_result.see(tk.END)

            self.label_status.config(text=f"Procesando {i + 1}/{total_ips} IPs...")
            self.root.update_idletasks()

            if (not ip.startswith(('192.168.', '10.', '172.16.', '127.'))
                    and i < total_ips - 1):
                time.sleep(SLEEP_SECONDS)

        self.btn_guardar.config(state="normal")
        self.label_status.config(text=f"Listo. {len(self.resultados)} IPs procesadas.")

    def guardar_csv(self):
        if not self.resultados:
            messagebox.showwarning("Sin datos", "No hay resultados para guardar.")
            return

        path = filedialog.asksaveasfilename(
            title="Guardar resultados como CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("Todos los archivos", "*.*")]
        )
        if not path:
            return

        try:
            df = pd.DataFrame(self.resultados)
            cols = [
                "IP",
                "Nombre / Organización",
                "País",
                "Estado",
                "Detecciones/Motores",
                "Último Análisis",
                "Link Reporte"
            ]
            df = df[cols]
            df.to_csv(path, index=False, encoding="utf-8-sig")

            messagebox.showinfo("CSV guardado", f"Archivo CSV guardado en:\n{path}")
        except Exception as e:
            messagebox.showerror("Error al guardar CSV", f"Ocurrió un error al guardar el CSV:\n{e}")


if __name__ == "__main__":
    root = tk.Tk()
    # Intentar poner el icono personalizado
    try:
        if ICON_PATH.exists():
            root.iconbitmap(default=str(ICON_PATH))
    except Exception as e:
        # Si algo falla, simplemente no usamos icono personalizado
        pass
    app = VTApp(root)
    root.mainloop()
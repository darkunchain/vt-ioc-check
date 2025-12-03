# @title Analizador VT: IPs sin Errores de Fecha
import requests
import time
import pandas as pd
from datetime import datetime, timezone # <--- Importación actualizada
from google.colab import files
import io

# --- ⚙️ CONFIGURACIÓN ⚙️ ---
# 👇 PEGA TU API KEY AQUÍ 👇
API_KEY = 'My4p1K3y'
# ---------------------------

def consultar_virustotal_ip(ip, api_key):
    url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip}'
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

            # 3. Fecha (CORREGIDO EL ERROR DE DEPRECATION)
            timestamp = attrs.get('last_analysis_date', 0)
            if timestamp:
                # Usamos la forma moderna con timezone.utc
                last_date = datetime.fromtimestamp(timestamp, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
            else:
                last_date = "-"

            # 4. Ratio
            malicious = stats['malicious']
            total = sum(stats.values())
            ratio_str = f"{malicious}/{total}"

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

# --- EJECUCIÓN ---
print("⬇️ [Paso 1] Sube tu archivo .txt con las IPs:")
uploaded = files.upload()

if uploaded:
    nombre_archivo = list(uploaded.keys())[0]
    content = uploaded[nombre_archivo].decode("utf-8")
    lista_ips = [line.strip() for line in content.split('\n') if line.strip()]

    print(f"\n🔍 Analizando {len(lista_ips)} IPs...")
    print(f"{'IP':<16} | {'Nombre / Org':<25} | {'País':<4} | {'Estado'}")
    print("-" * 70)

    resultados = []

    for i, ip in enumerate(lista_ips):

        # Filtro IPs privadas
        if ip.startswith(('192.168.', '10.', '172.16.', '127.')):
            data_local = {
                "IP": ip, "Nombre / Organización": "Red Local (LAN)", "País": "-",
                "Estado": "PRIVADA", "Detecciones/Motores": "-",
                "Último Análisis": "-", "Link Reporte": "-"
            }
            resultados.append(data_local)
            print(f"{ip:<16} | {'Red Local':<25} | {'-':<4} | PRIVADA")
            continue

        data = consultar_virustotal_ip(ip, API_KEY)
        resultados.append(data)

        # Imprimir en consola
        nombre_print = (data['Nombre / Organización'][:23] + '..') if len(data['Nombre / Organización']) > 23 else data['Nombre / Organización']
        print(f"{ip:<16} | {nombre_print:<25} | {data['País']:<4} | {data['Estado']}")

        if i < len(lista_ips) - 1:
            time.sleep(15)

    # Crear Excel
    df = pd.DataFrame(resultados)

    # Asegurar el orden de columnas
    cols = ["IP", "Nombre / Organización", "País", "Estado", "Detecciones/Motores", "Último Análisis", "Link Reporte"]
    df = df[cols]

    nombre_salida = "Reporte_IPs_Final.xlsx"
    df.to_excel(nombre_salida, index=False)

    print("-" * 70)
    print(f"✅ ¡Listo! Descargando {nombre_salida}...")
    files.download(nombre_salida)
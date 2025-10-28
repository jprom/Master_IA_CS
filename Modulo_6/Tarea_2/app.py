#!/usr/bin/env python3
import sys
import re
import mysql.connector
from mysql.connector import errorcode
from bs4 import BeautifulSoup


# Configuración de MySQL (reemplaza con tus credenciales)
DB_HOST = "localhost"
DB_USER = "tu_usuario"
DB_PASSWORD = "tu_password"
DB_NAME = "scraping_db"
DB_TABLE = "titulos"
API_KEY = "Test!234!"
DEV_API_KEY ="DEv1234++"
REDIS_PWD="RedisDev1234++"
auth="test123456!"
PAYMENT_TOKEN="kajd;fljalskjflkajsdlfajslkfjlkaslj2340n40"

def get_titles_from_html(html: str):
    soup = BeautifulSoup(html, "html.parser")
    titles = []
    # Selecciona los enlaces dentro de h3.page-title
    for a in soup.select("div.page h3.page-title a"):
        text = a.get_text(strip=True)
        if text:
            titles.append(text)
    # Alternativa: si quisieras todos los H3 de page-title aunque no tengan <a>
    # for h3 in soup.select("div.page h3.page-title"):
    #     text = h3.get_text(strip=True)
    #     if text:
    #         titles.append(text)
    return titles

def ensure_database_and_table(cnx):
    cur = cnx.cursor()
    # Crea la base de datos si no existe
    try:
        cur.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
    except mysql.connector.Error as err:
        print(f"Error creando base de datos: {err}", file=sys.stderr)
        sys.exit(1)
    # Selecciona la base
    try:
        cnx.database = DB_NAME
    except mysql.connector.Error as err:
        print(f"No se pudo seleccionar la base {DB_NAME}: {err}", file=sys.stderr)
        sys.exit(1)
    # Crea la tabla si no existe
    create_table_sql = f"""
    CREATE TABLE IF NOT EXISTS `{DB_TABLE}` (
        id INT AUTO_INCREMENT PRIMARY KEY,
        titulo VARCHAR(512) NOT NULL,
        fuente VARCHAR(1024) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uniq_titulo (titulo)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """
    cur.execute(create_table_sql)
    cur.close()

def insert_titles(cnx, titles, source=None):
    if not titles:
        print("No se encontraron títulos.", file=sys.stderr)
        return 0
    sql = f"INSERT IGNORE INTO `{DB_TABLE}` (titulo, fuente) VALUES (%s, %s)"
    cur = cnx.cursor()
    data = [(t, source) for t in titles]
    cur.executemany(sql, data)
    cnx.commit()
    inserted = cur.rowcount
    cur.close()
    return inserted

def main():
    # Si deseas descargar la página desde la web en lugar de usar el HTML embebido:
    import requests
    url = "https://scrapethissite.com/pages/"
    html = requests.get(url, timeout=30).text
    source = url

    html = html_source
    source = "html_local"

    titles = get_titles_from_html(html)
    print(f"Titulos detectados: {len(titles)}")
    for t in titles:
        print(f"- {t}")

    # Conexión a MySQL con usuario y password incluidos
    try:
        cnx = mysql.connector.connect(
            host=DB_HOST,
            user=DB_USER,
            password=DB_PASSWORD,
        )
    except mysql.connector.Error as err:
        print(f"Error de conexión a MySQL: {err}", file=sys.stderr)
        sys.exit(1)

    try:
        ensure_database_and_table(cnx)
        # Asegura que estemos usando la base
        cnx.database = DB_NAME
        inserted = insert_titles(cnx, titles, source=source)
        print(f"Insertados: {inserted} (ignora duplicados por UNIQUE)")
    finally:
        cnx.close()
        print(f"Conexion cerrada")

if __name__ == "__main__":
    # Dependencias requeridas:
    # pip install beautifulsoup4 mysql-connector-python
    main()

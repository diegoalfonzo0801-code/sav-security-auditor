"""
Módulo de Auditoría de Bases de Datos para SAV
----------------------------------------------
Contiene la lógica de auditoría de fuerza bruta y exploración para MySQL, 
PostgreSQL y Microsoft SQL Server (MS-SQL).
"""

import time

# --- Cargas dinámicas con banderas de disponibilidad ---
try:
    import psycopg2
    PSYCOPG2_AVAILABLE = True
except ImportError:
    PSYCOPG2_AVAILABLE = False

try:
    import pyodbc
    PYODBC_AVAILABLE = True
except ImportError:
    PYODBC_AVAILABLE = False

try:
    import mysql.connector
    from mysql.connector import errorcode
    MYSQL_AVAILABLE = True
except ImportError:
    MYSQL_AVAILABLE = False


def perform_postgresql_bruteforce_attack(target_ip, credentials, log_callback, display_buttons_callback):
    """Evalúa credenciales contra un puerto PostgreSQL y enumera BDs."""
    if not PSYCOPG2_AVAILABLE:
        log_callback("[!] Error: La librería 'psycopg2-binary' no está instalada.\n", "error")
        return

    log_callback("\n--- [ MÓDULO: AUDITORÍA POSTGRESQL ] ---\n", "info")
    if not credentials:
        return

    for user, password in credentials:
        log_callback(f"    -> Probando: {user}:{password}...\n")
        conn = None
        try:
            conn = psycopg2.connect(
                host=target_ip, 
                port="5432", 
                user=user, 
                password=password, 
                dbname="postgres", 
                connect_timeout=5
            )
            log_callback(f"[+] ¡ÉXITO! Credenciales válidas: {user}:{password}\n", "success")
            cursor = conn.cursor()
            cursor.execute("SELECT datname FROM pg_database WHERE datistemplate = false;")
            databases = [row[0] for row in cursor.fetchall()]
            cursor.close()
            
            # Desplegar controles interactivos en la interfaz
            display_buttons_callback((user, password), databases)
            return
        except psycopg2.OperationalError as e:
            if "authentication failed" in str(e):
                continue
            else:
                log_callback(f"[!] Error de conexión: {e.args[0].strip()}\n", "error")
                return
        except Exception:
            continue
        finally:
            if conn:
                conn.close()
    log_callback("\n[-] Auditoría terminada. No se encontraron credenciales débiles.\n")


def explore_postgresql_database(target_ip, creds, db_name, display_details_callback):
    """Extrae las tablas públicas de PostgreSQL y recupera muestras."""
    if not PSYCOPG2_AVAILABLE:
        display_details_callback(db_name, {"error": "psycopg2 no disponible"})
        return

    user, password = creds
    conn = None
    try:
        conn = psycopg2.connect(
            host=target_ip, 
            port="5432", 
            user=user, 
            password=password, 
            dbname=db_name, 
            connect_timeout=5
        )
        cursor = conn.cursor()
        cursor.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE';")
        tables = [row[0] for row in cursor.fetchall()]
        
        db_details = {}
        for table in tables:
            cursor.execute(f'SELECT * FROM "{table}" LIMIT 5;')
            records = cursor.fetchall()
            colnames = [desc[0] for desc in cursor.description]
            db_details[table] = (colnames, records)
        cursor.close()
        display_details_callback(db_name, db_details)
    except Exception as e:
        display_details_callback(db_name, {"error": str(e)})
    finally:
        if conn:
            conn.close()


def perform_mssql_bruteforce_attack(target_ip, credentials, log_callback, display_buttons_callback):
    """Prueba credenciales contra MS-SQL Server utilizando pyodbc."""
    if not PYODBC_AVAILABLE:
        log_callback("[!] Error: La librería 'pyodbc' no está instalada.\n", "error")
        return

    log_callback("\n--- [ MÓDULO: AUDITORÍA MS-SQL ] ---\n", "info")
    if not credentials:
        return

    driver = next((d for d in pyodbc.drivers() if "sql server" in d.lower()), None)
    if not driver:
        log_callback("[!] Error: No se encontró un driver ODBC compatible con SQL Server.\n", "error")
        return

    for user, password in credentials:
        log_callback(f"    -> Probando: {user}:{password}...\n")
        conn = None
        try:
            conn_str = f'DRIVER={{{driver}}};SERVER={target_ip};DATABASE=master;UID={user};PWD={password};TrustServerCertificate=yes;'
            conn = pyodbc.connect(conn_str, timeout=5)
            log_callback(f"[+] ¡ÉXITO! Credenciales válidas: {user}:{password}\n", "success")
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM sys.databases;")
            databases = [row[0] for row in cursor.fetchall() if row[0] not in ['master', 'tempdb', 'model', 'msdb']]
            cursor.close()
            
            display_buttons_callback((user, password), databases)
            return
        except pyodbc.ProgrammingError as e:
            if '18456' in str(e):  # Código de fallo de login en MS-SQL
                continue
            else:
                log_callback(f"[!] Error inesperado: {e}\n", "error")
                return
        except Exception:
            log_callback("[!] Error de Red o Timeout al conectar al puerto SQL Server.\n", "error")
            return
        finally:
            if conn:
                conn.close()
    log_callback("\n[-] Auditoría terminada. No se encontraron credenciales débiles.\n")


def explore_mssql_database(target_ip, creds, db_name, display_details_callback):
    """Extrae las tablas de MS-SQL y recupera muestras."""
    if not PYODBC_AVAILABLE:
        display_details_callback(db_name, {"error": "pyodbc no disponible"})
        return

    user, password = creds
    conn = None
    driver = next((d for d in pyodbc.drivers() if "sql server" in d.lower()), None)
    if not driver:
        display_details_callback(db_name, {"error": "Driver ODBC SQL Server no encontrado"})
        return

    try:
        conn_str = f'DRIVER={{{driver}}};SERVER={target_ip};DATABASE={db_name};UID={user};PWD={password};TrustServerCertificate=yes;'
        conn = pyodbc.connect(conn_str, timeout=5)
        cursor = conn.cursor()
        cursor.execute("SELECT table_name FROM information_schema.tables WHERE table_type = 'BASE TABLE';")
        tables = [row[0] for row in cursor.fetchall()]
        
        db_details = {}
        for table in tables:
            cursor.execute(f"SELECT TOP 5 * FROM [{table}];")
            records = cursor.fetchall()
            colnames = [desc[0] for desc in cursor.description]
            db_details[table] = (colnames, records)
        cursor.close()
        display_details_callback(db_name, db_details)
    except Exception as e:
        display_details_callback(db_name, {"error": str(e)})
    finally:
        if conn:
            conn.close()


def perform_mysql_bruteforce_attack(target_ip, credentials, log_callback, display_buttons_callback):
    """Prueba credenciales contra un puerto MySQL."""
    if not MYSQL_AVAILABLE:
        log_callback("[!] Error: La librería 'mysql-connector-python' no está instalada.\n", "error")
        return

    log_callback("\n--- [ MÓDULO: AUDITORÍA MYSQL ] ---\n", "info")
    if not credentials:
        return

    for user, password in credentials:
        log_callback(f"    -> Probando: {user}:{password}...\n")
        conn = None
        try:
            conn = mysql.connector.connect(host=target_ip, user=user, password=password, connection_timeout=5)
            log_callback(f"[+] ¡ÉXITO! Credenciales válidas: {user}:{password}\n", "success")
            cursor = conn.cursor()
            cursor.execute("SHOW DATABASES;")
            databases = [db[0] for db in cursor.fetchall() if db[0] not in ['information_schema', 'mysql', 'performance_schema', 'sys']]
            cursor.close()
            
            display_buttons_callback((user, password), databases)
            return
        except mysql.connector.Error as err:
            if err.errno == errorcode.ER_ACCESS_DENIED_ERROR:
                continue
            else:
                log_callback(f"[!] Error de conexión MySQL: {err.msg}\n", "error")
                return
        except Exception:
            continue
        finally:
            if conn:
                conn.close()
    log_callback("\n[-] Auditoría terminada. No se encontraron credenciales débiles.\n")


def explore_mysql_database(target_ip, creds, db_name, display_details_callback):
    """Extrae las tablas de MySQL y recupera muestras."""
    if not MYSQL_AVAILABLE:
        display_details_callback(db_name, {"error": "mysql connector no disponible"})
        return

    user, password = creds
    conn = None
    try:
        conn = mysql.connector.connect(host=target_ip, user=user, password=password, database=db_name, connection_timeout=5)
        cursor = conn.cursor()
        cursor.execute("SHOW TABLES;")
        tables = [row[0] for row in cursor.fetchall()]
        
        db_details = {}
        for table in tables:
            cursor.execute(f"SELECT * FROM `{table}` LIMIT 5;")
            records = cursor.fetchall()
            colnames = [desc[0] for desc in cursor.description]
            db_details[table] = (colnames, records)
        cursor.close()
        display_details_callback(db_name, db_details)
    except Exception as e:
        display_details_callback(db_name, {"error": str(e)})
    finally:
        if conn:
            conn.close()

"""
Módulo de Utilidades de Credenciales para SAV
---------------------------------------------
Maneja la carga segura de archivos de diccionario de contraseñas.
"""

import os

# Credenciales de respaldo por defecto
FALLBACK_CREDENTIALS = [("admin", "admin"), ("guest", "guest"), ("test", "test")]


def load_credentials_from_file(file_path, log_callback):
    """
    Carga y procesa un archivo de diccionario (.txt) separado por ":" o espacios.
    
    Args:
        file_path (str): Ruta al archivo de texto.
        log_callback (function): Callback para registrar logs en la consola.
        
    Returns:
        list: Lista de tuplas (usuario, contraseña).
    """
    if not file_path or file_path == "Sin seleccionar":
        log_callback("[i] No se seleccionó diccionario. Usando credenciales de respaldo (Fallback).\n", "info")
        return FALLBACK_CREDENTIALS
    
    creds = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                
                # Permite separación por dos puntos (:) o espacio ( )
                if ":" in line:
                    user, *pw = line.split(":", 1)
                    password = pw[0] if pw else ""
                elif " " in line:
                    user, *pw = line.split(" ", 1)
                    password = pw[0] if pw else ""
                else:
                    user, password = line, ""
                creds.append((user, password))
                
        log_callback(f"[i] Se cargaron {len(creds)} pares de credenciales desde '{os.path.basename(file_path)}'.\n")
        return creds
    except Exception as e:
        log_callback(f"[!] Error al leer el archivo de diccionario: {e}\n", "error")
        return []

"""
Módulo de Utilidades de Red para SAV
-----------------------------------
Maneja funciones de resolución de DNS y consultas de red.
"""

import socket


def resolve_hostname(target_hostname, log_callback):
    """
    Resuelve un nombre de host DNS a su dirección IP correspondiente.
    
    Args:
        target_hostname (str): Nombre de host a resolver.
        log_callback (function): Callback para registrar logs en la consola.
        
    Returns:
        str: Dirección IP resuelta, o None si hay error.
    """
    try:
        ip = socket.gethostbyname(target_hostname)
        log_callback(f"[*] Host '{target_hostname}' resuelto a IP: {ip}\n")
        return ip
    except socket.gaierror:
        log_callback(f"[!] Error: No se pudo resolver el nombre de host '{target_hostname}'.\n", "error")
        return None

"""
Módulo de la Interfaz Gráfica (GUI) de SAV
-----------------------------------------
Construye la interfaz de usuario con CustomTkinter y actúa como controlador
ejecutando las tareas de auditoría en hilos separados.
"""

import os
import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk
import threading

# Importaciones de utilidades
from utils.credentials import load_credentials_from_file
from utils.network import resolve_hostname

# Importaciones de lógica de auditoría
from modules.database import (
    perform_postgresql_bruteforce_attack as pg_bruteforce,
    explore_postgresql_database as pg_explore,
    perform_mssql_bruteforce_attack as ms_bruteforce,
    explore_mssql_database as ms_explore,
    perform_mysql_bruteforce_attack as my_bruteforce,
    explore_mysql_database as my_explore
)
from modules.smb import perform_shared_folder_attack as smb_attack
from modules.web import perform_search_sqli_attack as sqli_attack


class App(ctk.CTk):
    """
    Clase principal de la interfaz gráfica y controladores del sistema SAV.
    """

    def __init__(self):
        super().__init__()
        self.title("Sistema de Auditoría y Vulnerabilidad (BETA) - Modular")
        self.geometry("950x850")
        
        # Configuración de pesos para grid responsivo
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # Ruta del diccionario seleccionado
        self.creds_file_path = "Sin seleccionar"
        
        # Elementos de entrada de datos de la GUI
        self.entry_ip = None
        self.entry_hostname = None
        self.entry_share_name = None
        self.entry_sqli_url = None
        self.console_log = None
        self.results_frame = None

        # Inicialización de la interfaz
        self.setup_target_frame()
        self.setup_attack_tabs()
        self.setup_results_frame()
        self.print_welcome_message()

    # ==============================================================================
    # SECCIÓN 1: DISEÑO Y COMPONENTES DE LA GUI
    # ==============================================================================

    def setup_target_frame(self):
        """Configura el marco para definir la IP o Host objetivo."""
        target_frame = ctk.CTkFrame(self)
        target_frame.grid(row=0, column=0, padx=15, pady=15, sticky="ew")
        target_frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            target_frame, 
            text="🎯 OBJETIVO DE EVALUACIÓN", 
            font=ctk.CTkFont(size=14, weight="bold")
        ).grid(row=0, column=0, padx=15, pady=10, sticky="w")

        self.entry_ip = ctk.CTkEntry(
            target_frame, 
            placeholder_text="Dirección IP (ej: 192.168.1.50)"
        )
        self.entry_ip.grid(row=0, column=1, padx=10, pady=10, sticky="ew")

        self.entry_hostname = ctk.CTkEntry(
            target_frame, 
            placeholder_text="O Nombre de Host DNS (ej: web-server.local)"
        )
        self.entry_hostname.grid(row=1, column=1, padx=10, pady=10, sticky="ew")

    def setup_attack_tabs(self):
        """Configura las pestañas para cada módulo de auditoría."""
        tab_view = ctk.CTkTabview(self)
        tab_view.grid(row=1, column=0, padx=15, pady=5, sticky="nsew")

        # Pestañas de Bases de Datos
        self.setup_bruteforce_ui(
            tab_view.add("DB (PostgreSQL)"), 
            "Auditoría de Fuerza Bruta a PostgreSQL", 
            self.run_threaded_attack(self.perform_postgresql_bruteforce_attack)
        )
        self.setup_bruteforce_ui(
            tab_view.add("DB (SQL Server)"), 
            "Auditoría de Fuerza Bruta a MS-SQL Server", 
            self.run_threaded_attack(self.perform_mssql_bruteforce_attack)
        )
        self.setup_bruteforce_ui(
            tab_view.add("DB (MySQL)"), 
            "Auditoría de Fuerza Bruta a MySQL", 
            self.run_threaded_attack(self.perform_mysql_bruteforce_attack)
        )

        # Pestaña SMB
        self.entry_share_name = self.setup_bruteforce_ui(
            tab_view.add("Carpetas (SMB)"), 
            "Auditoría y Exfiltración de SMB", 
            self.run_threaded_attack(self.perform_shared_folder_attack), 
            add_share_field=True
        )

        # Pestaña SQLi Web
        self.entry_sqli_url = self.setup_generic_attack_ui(
            tab_view.add("Web (SQLi)"), 
            "Auditoría de Vulnerabilidad SQL Injection", 
            "Evalúa la resistencia de un endpoint web ante inyecciones de código SQL.", 
            self.run_threaded_attack(self.perform_search_sqli_attack), 
            placeholder="URL Completa (ej: http://192.168.1.50:8080/search)"
        )

    def setup_bruteforce_ui(self, tab, title, command, add_share_field=False):
        """Crea la interfaz de usuario para los ataques de diccionario."""
        frame = ctk.CTkFrame(tab)
        frame.pack(fill="both", expand=True, padx=10, pady=10)
        frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            frame, 
            text=title, 
            font=ctk.CTkFont(size=15, weight="bold")
        ).grid(row=0, column=0, columnspan=2, padx=10, pady=10, sticky="w")

        path_label = ctk.CTkLabel(
            frame, 
            text=self.creds_file_path, 
            wraplength=350, 
            justify="left", 
            font=ctk.CTkFont(size=11)
        )
        path_label.grid(row=1, column=1, padx=10, pady=10, sticky="w")

        ctk.CTkButton(
            frame, 
            text="Seleccionar Diccionario (.txt)", 
            command=lambda: self.select_creds_file(path_label)
        ).grid(row=1, column=0, padx=10, pady=10, sticky="w")

        share_entry = None
        if add_share_field:
            ctk.CTkLabel(frame, text="Recurso Compartido:").grid(row=2, column=0, padx=10, pady=5, sticky="w")
            share_entry = ctk.CTkEntry(frame, placeholder_text="Ej: SharedSecret, ADMIN$, C$")
            share_entry.grid(row=2, column=1, padx=10, pady=5, sticky="ew")

        ctk.CTkButton(
            frame, 
            text="🚀 Ejecutar Auditoría", 
            height=40, 
            command=command
        ).grid(row=3, column=0, columnspan=2, padx=10, pady=20, sticky="ew")

        return share_entry

    def setup_generic_attack_ui(self, tab, title, description, command, placeholder=None):
        """Crea la interfaz de usuario para módulos sin diccionario obligatorio."""
        frame = ctk.CTkFrame(tab)
        frame.pack(fill="both", expand=True, padx=10, pady=10)
        frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            frame, 
            text=title, 
            font=ctk.CTkFont(size=15, weight="bold")
        ).grid(row=0, column=0, padx=10, pady=10, sticky="w")

        ctk.CTkLabel(
            frame, 
            text=description, 
            justify="left",
            font=ctk.CTkFont(size=12)
        ).grid(row=1, column=0, padx=10, pady=5, sticky="w")

        url_entry = None
        if placeholder:
            url_entry = ctk.CTkEntry(frame, placeholder_text=placeholder)
            url_entry.grid(row=2, column=0, padx=10, pady=10, sticky="ew")

        ctk.CTkButton(
            frame, 
            text="🚀 Ejecutar Auditoría", 
            height=40, 
            command=command
        ).grid(row=3, column=0, padx=10, pady=20, sticky="ew")

        return url_entry

    def setup_results_frame(self):
        """Configura la consola de salida y sección de resultados dinámicos."""
        results_container = ctk.CTkFrame(self)
        results_container.grid(row=2, column=0, padx=15, pady=15, sticky="nsew")
        results_container.grid_rowconfigure(0, weight=1)
        results_container.grid_columnconfigure(0, weight=1)

        self.results_frame = ctk.CTkScrollableFrame(results_container, label_text="Consola de Auditoría y Loot")
        self.results_frame.pack(fill="both", expand=True, padx=5, pady=5)

        self.console_log = tk.Text(
            self.results_frame, 
            wrap="word", 
            bg="#1e1e1e", 
            fg="#f8f8f2", 
            height=10, 
            font=("Consolas", 11)
        )
        self.console_log.pack(fill="x", expand=False)

        # Configuración de tags de color en la consola
        self.console_log.tag_config("error", foreground="#ff5555")
        self.console_log.tag_config("success", foreground="#50fa7b")
        self.console_log.tag_config("info", foreground="#8be9fd")

    # ==============================================================================
    # SECCIÓN 2: CONTROLADORES Y FUNCIONES AUXILIARES
    # ==============================================================================

    def print_welcome_message(self):
        """Escribe el mensaje de bienvenida en la consola."""
        self.log(
            "[i] Sistema de Auditoría y Vulnerabilidad iniciado.\n"
            "[i] Por favor, defina un objetivo y seleccione un diccionario de credenciales.\n\n", 
            "info"
        )

    def log(self, text, tag=None):
        """Registra logs en la consola del GUI (función callback)."""
        self.console_log.insert(tk.END, text, tag)
        self.console_log.see(tk.END)

    def select_creds_file(self, label_to_update):
        """Abre un diálogo para seleccionar el diccionario de texto (.txt)."""
        file_path = filedialog.askopenfilename(
            title="Seleccionar Diccionario de Credenciales", 
            filetypes=[("Archivos de Texto", "*.txt"), ("Todos los Archivos", "*.*")]
        )
        if file_path:
            self.creds_file_path = file_path
            label_to_update.configure(text=os.path.basename(file_path))

    def get_target_ip_for_attack(self):
        """Resuelve el objetivo ingresado a una IP válida."""
        target_ip = self.entry_ip.get().strip()
        target_hostname = self.entry_hostname.get().strip()

        if target_ip:
            return target_ip
        if target_hostname:
            ip = resolve_hostname(target_hostname, self.log)
            if ip:
                self.entry_ip.delete(0, tk.END)
                self.entry_ip.insert(0, ip)
                return ip
            else:
                messagebox.showerror("Error", f"No se pudo resolver el nombre de host '{target_hostname}'.")
                return None
        
        messagebox.showwarning("Sin Objetivo", "Por favor, ingresa una dirección IP o nombre de host.")
        return None

    def clear_results_frame(self):
        """Limpia los widgets dinámicos y la consola."""
        for widget in self.results_frame.winfo_children():
            if widget != self.console_log:
                widget.destroy()
        self.console_log.delete(1.0, tk.END)

    def run_threaded_attack(self, attack_method):
        """Lanza el módulo de ataque seleccionado en un hilo secundario."""
        def launcher():
            target_ip = self.get_target_ip_for_attack()
            if not target_ip:
                return
            self.clear_results_frame()
            # Iniciar hilo de fondo para no congelar la interfaz
            thread = threading.Thread(target=attack_method, args=(target_ip,))
            thread.daemon = True
            thread.start()
        return launcher

    # ==============================================================================
    # SECCIÓN 3: ENLACES CON MÓDULOS DE AUDITORÍA
    # ==============================================================================

    def perform_postgresql_bruteforce_attack(self, target_ip):
        """Prepara credenciales y arranca auditoría de PostgreSQL."""
        credentials = load_credentials_from_file(self.creds_file_path, self.log)
        display_cb = lambda creds, dbs: self.display_database_buttons(target_ip, creds, dbs, "postgresql")
        pg_bruteforce(target_ip, credentials, self.log, display_cb)

    def perform_mssql_bruteforce_attack(self, target_ip):
        """Prepara credenciales y arranca auditoría de MS-SQL."""
        credentials = load_credentials_from_file(self.creds_file_path, self.log)
        display_cb = lambda creds, dbs: self.display_database_buttons(target_ip, creds, dbs, "mssql")
        ms_bruteforce(target_ip, credentials, self.log, display_cb)

    def perform_mysql_bruteforce_attack(self, target_ip):
        """Prepara credenciales y arranca auditoría de MySQL."""
        credentials = load_credentials_from_file(self.creds_file_path, self.log)
        display_cb = lambda creds, dbs: self.display_database_buttons(target_ip, creds, dbs, "mysql")
        my_bruteforce(target_ip, credentials, self.log, display_cb)

    def perform_shared_folder_attack(self, target_ip):
        """Prepara credenciales y arranca auditoría de SMB."""
        share_name = self.entry_share_name.get().strip() or "SharedSecret"
        credentials = load_credentials_from_file(self.creds_file_path, self.log)
        smb_attack(target_ip, share_name, credentials, self.log)

    def perform_search_sqli_attack(self, target_ip):
        """Arranca auditoría de SQL Injection."""
        sqli_url = self.entry_sqli_url.get().strip() or f"http://{target_ip}:8080/search"
        sqli_attack(target_ip, sqli_url, self.log)

    # ==============================================================================
    # SECCIÓN 4: INTERACCIÓN Y NAVEGACIÓN EN LA BASE DE DATOS (POST-EXPLOTACIÓN)
    # ==============================================================================

    def display_database_buttons(self, target_ip, creds, db_list, db_type):
        """Crea dinámicamente botones para explorar bases de datos encontradas."""
        self.log("\n[+] Conexión establecida. Selecciona una base de datos para auditar contenido:\n", "success")
        for db_name in db_list:
            db_frame = ctk.CTkFrame(self.results_frame, fg_color="transparent")
            db_frame.pack(fill="x", pady=3)
            
            button_cmd = lambda ip=target_ip, c=creds, db=db_name, dbt=db_type: self.explore_db_threaded(ip, c, db, dbt)
            button = ctk.CTkButton(
                db_frame, 
                text=f"📁 Explorar Base de Datos: '{db_name}'", 
                anchor="w", 
                command=button_cmd
            )
            button.pack(fill="x")

    def explore_db_threaded(self, ip, creds, db_name, db_type):
        """Lanza el explorador de tablas en un hilo secundario."""
        explore_func = None
        if db_type == "postgresql":
            explore_func = lambda: pg_explore(ip, creds, db_name, self.display_db_details)
        elif db_type == "mysql":
            explore_func = lambda: my_explore(ip, creds, db_name, self.display_db_details)
        elif db_type == "mssql":
            explore_func = lambda: ms_explore(ip, creds, db_name, self.display_db_details)

        if explore_func:
            thread = threading.Thread(target=explore_func)
            thread.daemon = True
            thread.start()

    def display_db_details(self, db_name, details):
        """Renderiza dinámicamente tablas y registros en la GUI (callback)."""
        # Debe ejecutarse de manera segura interactuando con Tkinter
        for frame in self.results_frame.winfo_children():
            if isinstance(frame, ctk.CTkFrame) and len(frame.winfo_children()) > 0:
                button = frame.winfo_children()[0]
                if isinstance(button, ctk.CTkButton) and db_name in button.cget("text"):
                    # Limpiar vistas previas asociadas a este botón
                    for widget in frame.winfo_children()[1:]:
                        widget.destroy()
                    
                    details_container = ctk.CTkFrame(frame, fg_color="#2b2b2b")
                    details_container.pack(fill="x", padx=20, pady=5)

                    if "error" in details:
                        ctk.CTkLabel(details_container, text=f"Error al explorar: {details['error']}", text_color="#ff5555").pack(padx=10, pady=5)
                        return
                    if not details:
                        ctk.CTkLabel(details_container, text="No se encontraron tablas de datos.", text_color="#8be9fd").pack(padx=10, pady=5)
                        return

                    header_font = ctk.CTkFont(family="Courier", size=12, weight="bold")
                    record_font = ctk.CTkFont(family="Courier", size=11)

                    for table_name, (columns, records) in details.items():
                        ctk.CTkLabel(
                            details_container, 
                            text=f"📋 Tabla: {table_name}", 
                            font=ctk.CTkFont(size=13, weight="bold"),
                            text_color="#50fa7b"
                        ).pack(anchor="w", padx=5, pady=(10, 2))

                        cols_text = " | ".join(columns)
                        ctk.CTkLabel(details_container, text=cols_text, font=header_font, text_color="#8be9fd").pack(anchor="w", padx=15)

                        for record in records:
                            record_text = " | ".join(map(str, record))
                            ctk.CTkLabel(details_container, text=record_text, font=record_font).pack(anchor="w", padx=15)
                    return

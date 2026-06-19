"""
Punto de Entrada del Sistema de Auditoría y Vulnerabilidad (SAV)
---------------------------------------------------------------
Arranca la interfaz gráfica modularizada de CustomTkinter.
Ejecución:
    python auditoria.py
"""

from gui.app import App

if __name__ == "__main__":
    app = App()
    app.mainloop()
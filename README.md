# SAV - Sistema de Auditoría y Vulnerabilidad 🎯

**SAV** es una herramienta de escritorio escrita en Python diseñada para administradores de sistemas y profesionales de ciberseguridad. Permite evaluar de manera rápida y automatizada la fortaleza de credenciales en bases de datos y servicios compartidos en red (SMB), así como la resistencia de endpoints web a inyecciones de código SQL.

La aplicación cuenta con una interfaz gráfica moderna, oscura e interactiva basada en **CustomTkinter** y un motor de tareas asíncronas para evitar bloqueos durante auditorías intensivas.

---

## 🚀 Características Principales

*   **Auditoría de Fuerza Bruta en Bases de Datos:**
    *   Soporte para **PostgreSQL**, **MySQL** y **Microsoft SQL Server (MS-SQL)**.
    *   Enumeración dinámica de bases de datos tras una autenticación exitosa.
    *   **Explorador Interactivo:** Permite navegar por tablas y visualizar muestras del contenido de la base de datos de manera directa desde la interfaz.
*   **Auditoría de Recursos Compartidos (SMB):**
    *   Evaluación de permisos en el puerto `445` usando diccionarios.
    *   Exfiltración automatizada de archivos en recursos compartidos hacia directorios temporales locales (demostración de impacto/loot).
*   **Escaneo Básico de Inyección SQL (SQLi):**
    *   Pruebas automáticas de parámetros en URLs web (`GET`) buscando errores de sintaxis y evasión de lógica comunes.
*   **Diseño Concurrente:**
    *   Uso de programación multi-hilo (`threading`) para que la interfaz siga respondiendo activamente mientras se ejecutan tareas de red.

---

## 🛠️ Instalación y Requisitos

### 1. Clonar el repositorio
```bash
git clone https://github.com/tu-usuario/Portafolio_GitHub.git
cd Portafolio_GitHub/sav
```

### 2. Instalar dependencias
Instala los paquetes necesarios definidos en `requirements.txt`:
```bash
pip install -r requirements.txt
```

> [!NOTE]
> *   Para auditar **MS-SQL Server**, asegúrate de tener instalados los drivers de SQL Server en tu sistema operativo (ODBC Driver).
> *   La auditoría de red avanzada y el uso de **Scapy/Impacket** pueden requerir privilegios de Administrador (Windows) o `sudo` (Linux) en ciertos entornos.

---

## 💻 Instrucciones de Uso

1.  Ejecuta la aplicación principal:
    ```bash
    python auditoria.py
    ```
2.  **Configurar el Objetivo:** Ingresa la dirección IP o el nombre de host (DNS) en el panel superior.
3.  **Cargar Credenciales:** Utiliza un archivo de texto plano (`.txt`) con combinaciones de credenciales. El formato recomendado es:
    ```text
    usuario:contraseña
    admin:admin123
    auditor:auditor_pass
    ```
    *Puedes guiarte del archivo de ejemplo [credentials.example.txt](credentials.example.txt).*
4.  **Ejecutar:** Selecciona la pestaña del servicio que deseas evaluar y haz clic en **Ejecutar Auditoría**.

---

## 🛡️ Descargo de Responsabilidad (Disclaimer)

> [!IMPORTANT]
> Esta herramienta fue desarrollada con fines **estrictamente educativos y de auditoría ética**. El uso de este software contra objetivos sin el consentimiento previo y por escrito del propietario es ilegal. El desarrollador no se hace responsable por daños directos o indirectos, pérdidas de información o consecuencias legales derivadas del uso indebido de esta herramienta.

---

## 📄 Licencia

Este proyecto está bajo la Licencia MIT. Consulta el archivo `LICENSE` para más detalles (o siéntete libre de adaptarlo).

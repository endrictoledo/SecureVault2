# SecureVault2 — Sistema de Gestión y Autorización de Órdenes Financieras Críticas

Proyecto final para la EE **Aspectos de Seguridad para el Desarrollo de Software** (Ingeniería de Software, Universidad Veracruzana, AGO 26 – ENE 27).

* **Docente:** Mtro. Ramón Gómez Romero
* **Equipo:** Endric (`END` / `EndricToledo`) y Oscar (`TheFatBv`)

---

## Arquitectura de 4 Capas

```text
[SecureVault-Cliente2 (JavaFX FXML, JDK 8)]
        │  TCP (127.0.0.1:8443) + Cifrado Híbrido Bidireccional (RSA-2048 + AES-128-CBC/IV) + Token HS256
        ▼
[SecureVault-Proxy2 (Reverse Proxy / Firewall Java)]
        │  Rate Limiting (20 req/10 s) + Límite de trama (5 MB) + Timeout (15 s)
        │  TCP (127.0.0.1:9090) + SobreM2M (Access Key ID + Timestamp ±30 s + HmacSHA256)
        ▼
[SecureVault-Server2 (Core Central Java + JDBC)]
        │  PreparedStatement + Menor Privilegio + Cifrado en Reposo (AES-128/IV)
        ▼
[MySQL 8.0+ / 9.5+ (securevault2_db — 5 tablas InnoDB)]
```

### Estructura del Repositorio

```text
SecureVault2/
├── SecureVault-Cliente2/   # UI JavaFX 8 FXML (Login, Operador, Autorizador, Auditor) + TecladoVirtualPane
│                           # + ClienteMaliciosoApp (arnés aislado de pentesting basado en EjemploJWTFX)
├── SecureVault-Proxy2/     # Firewall perimetral (ProxyServer :8443), Rate Limiting, LectorTramaSeguro, M2M HMAC
├── SecureVault-Server2/    # Core (CoreServer :9090), Auth/MFA/RBAC, Órdenes/No Repudio/SoD, Bitácora SHA-256
├── sql/                    # 01 esquema, 02 menor privilegio, 03 hashes/llaves públicas, 04 verificación
├── docs/                   # Pentesting, Matriz de 6 Vulnerabilidades y Documentación Ing. de Software (UML)
├── llaves_locales/         # Carpeta LOCAL de archivos .key (excluida de Git por .gitignore)
├── .gitignore
└── README.md
```

> **Advertencia:** `securevault.cliente2.ClienteMaliciosoApp` (junto con `ClienteMaliciosoController` y `ClienteMaliciosoView.fxml`) sigue el patrón del proyecto auxiliar `EjemploJWTFX` y permanece desconectado de `SecureVaultCliente2`. **Debe excluirse de cualquier despliegue productivo.**

---

## Requisitos Previos

* **JDK 8 obligatorio** (ej. `C:\Program Files\Java\jdk1.8.0_202`, que incluye JavaFX 8). Si tu `PATH` apunta a JDK 21/25, invoca explícitamente `javac.exe` y `java.exe` de JDK 8 o configura la plataforma `JDK_1.8` en NetBeans.
* **MySQL Server 8.0+ / 9.5+** activo en `127.0.0.1:3306`.
* **Apache NetBeans** (proyectos *Java with Ant*) o compilación directa por CLI con `libs/*.jar` ya incluidos (`gson-2.9.1.jar`, `mysql-connector-java-8.0.20.jar`).

---

## Variables de Entorno Obligatorias (Cero secretos en Git)

Configura estas **6 variables** en tu sistema operativo (las credenciales reales nunca se escriben en el código ni en el repositorio):

| Variable | Usada por | Formato / Propósito |
| :--- | :--- | :--- |
| `SV_ACCESS_KEY_ID` | Proxy y Core | Identificador M2M del nodo Proxy |
| `SV_PSK_SECRET` | Proxy y Core | Llave precompartida para firma `HmacSHA256` del canal M2M |
| `SV_DB_USER` | Core | Usuario JDBC de menor privilegio (ej. `usuario_menor_privilegio` o `sv_core_app`) |
| `SV_DB_PASS` | Core | Contraseña local del usuario JDBC |
| `SV_AES_STORAGE_KEY` | Core | Clave AES-128 de **exactamente 16 bytes ASCII** para cifrado en reposo de `ordenes` |
| `SV_TOKEN_SECRET` | Core | Secreto HMAC-SHA256 para firmar/validar tokens `[Header].[Payload].[Signature]` |

---

## Configuración Inicial de Base de Datos y Llaves Locales

Ejecutar los scripts SQL en **orden secuencial** como administrador (`root`):

1. **`sql/01_script_base_de_datos.sql`** — Crea `securevault2_db`, las 5 tablas (`roles`, `usuarios`, `ordenes`, `tokens_revocados`, `bitacora_seguridad`), el `CHECK chk_segregacion_funciones` y el registro `GENESIS` (`id_evento = 1`).
2. **`sql/02_usuario_menor_privilegio.sql`** — Crea `'usuario_menor_privilegio'@'localhost'` (reemplaza `'CONTRASEÑA DE LA BASE DE DATOS'` **solo localmente, sin subirlo a Git**) con:
   - `SELECT` únicamente en `roles` y `usuarios`.
   - `SELECT, INSERT, UPDATE` en `ordenes` y `tokens_revocados`.
   - `SELECT, INSERT` exclusivamente en `bitacora_seguridad` (sin `UPDATE` ni `DELETE`).
3. **`sql/03_generar_llaves_iniciales_para_cada_usuario.sql`** *(o ejecutar `securevault.server2.seguridad.GeneradorLlavesSetup`)* — Actualiza hashes/salts `PBKDF2WithHmacSHA256` y llaves públicas `RSA-2048` de los 3 usuarios semilla, y genera localmente los archivos `.key` en `llaves_locales/` (ignorados por `.gitignore`).
4. **`sql/04_verificar_seguridad.sql`** — Verifica tablas InnoDB, restricción `CHECK`, permisos `SHOW GRANTS`, ausencia de marcadores `TEMP_%`, cifrado en reposo e integridad del registro `GENESIS`. Incluye al final las pruebas negativas que deben fallar con `Error 1142` conectándose con el usuario de menor privilegio.

---

## Orden de Arranque

1. **Servicio MySQL** con `securevault2_db` inicializada.
2. **`SecureVault-Server2`** → clase principal `securevault.server2.CoreServer` (escucha exclusivamente en `127.0.0.1:9090`).
3. **`SecureVault-Proxy2`** → clase principal `securevault.proxy2.ProxyServer` (escucha en puerto `8443`).
4. **`SecureVault-Cliente2`** → clase principal `securevault.cliente2.SecureVaultCliente2` (UI JavaFX).
5. *(Solo pentesting)* **`ClienteMaliciosoApp`** → clase principal `securevault.cliente2.ClienteMaliciosoApp`.

### Usuarios de Prueba (sin contraseñas ni PINs en el repo)

| Rol | Usuario | Vista FXML | Llave privada local |
| :--- | :--- | :--- | :--- |
| `OPERADOR` | `operador1` | `OperadorView.fxml` | `llaves_locales/operador1_privada.key` |
| `AUTORIZADOR` | `autorizador1` | `AutorizadorView.fxml` | `llaves_locales/autorizador1_privada.key` |
| `AUDITOR` | `auditor1` | `AuditorView.fxml` | `llaves_locales/auditor1_privada.key` |

*(Los archivos `.key` y las contraseñas/PINs de prueba se comparten fuera de GitHub o se regeneran con `GeneradorLlavesSetup`.)*

---

## Suites de Prueba Automatizadas (JDK 8)

Desde NetBeans (`Shift+F6`) o CLI usando `jdk1.8.0_202`:

* **Sin mutar BD:**
  - `securevault.server2.dominio.TestPrimitivas`
  - `securevault.server2.seguridad.TestCrypto`
  - `securevault.server2.seguridad.TestToken`
  - `securevault.cliente2.seguridad.TestSecretoSeguro`
  - `securevault.cliente2.TestClienteDia4` *(modo unitario sin `-Dsv.test.*`)*
  - `securevault.proxy2.TestEstresRateLimit` *(verifica `429_RATE_LIMIT` y `413_TRAMA_MUY_GRANDE`)*
* **Con MySQL activo (`securevault2_db`):**
  - `securevault.server2.TestCoreDia4`
  - `securevault.server2.TestOrdenesDia5`
  - `securevault.server2.TestBitacoraDia6`
  - `securevault.server2.SuiteIntegracionFinal` *(10 pruebas E2E: M2M HMAC, anti-sniffing bidireccional, flujo Operador/Autorizador/Auditor, token alterado, firma RSA 1-bit, revocación `LOGOUT`, cadena SHA-256, JSON malformado y Magic Bytes falsos)*
  - `securevault.proxy2.TestCanalM2M` *(requiere `CoreServer` y `ProxyServer` encendidos)*

---

## Documentación Relacionada

* [Protocolo de Pentesting Controlado y Evidencias](docs/PENTESTING_PROTOCOLO_Y_EVIDENCIAS.md)
* [Matriz de Vulnerabilidades y Riesgos (6 entradas OWASP)](docs/MATRIZ_VULNERABILIDADES_Y_RIESGOS.md)
* [Documentación de Ingeniería de Software (Casos de Uso y Secuencia)](docs/DOCUMENTACION_ING_SOFTWARE.md)

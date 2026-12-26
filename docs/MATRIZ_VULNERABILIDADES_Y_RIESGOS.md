# Matriz de Vulnerabilidades y Riesgos — SecureVault2

Análisis de **6 debilidades críticas** propias de sistemas Java / Sockets TCP / MySQL bajo la cadena **`Bug → Vulnerabilidad → Amenaza → Riesgo`**, mapeadas a **OWASP Top 10 (2021 / 2025)** y enlazadas a las mitigaciones reales implementadas en `SecureVault2`.

> **Distribución del equipo (Día 9 del cronograma):** Entradas 1–3 redactadas/cubiertas por el bloque de **Endric** (BD, Control de Acceso/Tokens y Red) y entradas 4–6 por el bloque de **Oscar** (No Repudio, Bitácora Forense y Disponibilidad/Memoria/Dependencias).

---

## Tabla Resumen

| # | Bloque | Debilidad | OWASP Top 10 | Severidad (est. Base CVSS v3.1) | Mitigación Principal en `SecureVault2` | Estado |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | Endric | Inyección SQL y entrada no validada | `A03:2021` / `A05:2025` Injection | Crítica (9.8) | `PreparedStatement` + Primitivas de Dominio inmutables | **Mitigado** |
| **2** | Endric | Control de acceso roto, JWT `alg:"none"` y auto-aprobación | `A01:2021` / `A01:2025` Broken Access Control | Alta (8.8) | `PoliticaRBAC`, `TokenUtil` (`HS256` estricto + tiempo constante), `tokens_revocados`, `chk_segregacion_funciones` | **Mitigado** |
| **3** | Endric | Sniffing / interceptación y cifrado débil en tránsito | `A02:2021` / `A04:2025` Cryptographic Failures | Alta (7.4) | Cifrado híbrido bidireccional `RSA-2048` + `AES-128-CBC/IV` | **Mitigado parcial*** |
| **4** | Oscar | Repudio, alteración de orden y subida de archivo disfrazado | `A08:2021` / `A08:2025` Software & Data Integrity Failures | Alta (8.1) | `SHA256withRSA` + `GestorLlavesLocal` + revalidación en Core + bloqueo de `|` + Magic Bytes | **Mitigado** |
| **5** | Oscar | Manipulación o borrado de bitácoras forenses (*Tampering*) | `A09:2021` / `A09:2025` Security Logging & Monitoring Failures | Alta (7.5) | Cadena `SHA-256` (`BitacoraDAO` + `ServicioBitacoraCore`) + MySQL `SELECT, INSERT` | **Mitigado*** |
| **6** | Oscar | DoS/Slowloris, fuerza bruta, secretos en RAM y CVEs en JARs | `A04`/`A05`/`A06` (Insecure Design / Misconfig / Vulnerable Components) | Alta (7.5) | `LimitadorTasaIP`, `LectorTramaSeguro`, `setSoTimeout`, `ControlIntentosLogin`, `SecretoSeguro` | **Mitigado parcial*** |

*\*Ver columnas de riesgo residual en cada ficha.*

---

## Detalle de las 6 Entradas (`Bug → Vulnerabilidad → Amenaza → Riesgo`)

### 1. Inyección SQL y validación ausente en entradas (Endric)
- **Bug:** Concatenar texto recibido desde el socket directamente en consultas SQL (`"SELECT ... WHERE username = '" + raw + "'"`) o aceptar `String` sin restricciones de formato ni longitud.
- **Vulnerabilidad:** SQL Injection (`CWE-89`) e inyección de delimitadores/saltos de línea (`CWE-117`).
- **Amenaza:** Un atacante envía `' OR '1'='1`, montos negativos, scripts o caracteres `|`/`\n` para eludir autenticación, alterar órdenes o falsificar líneas de bitácora.
- **Riesgo:** Compromiso total de confidencialidad e integridad de `securevault2_db` y fraude financiero.
- **OWASP:** `A03:2021 Injection` (`A05:2025 Injection`).
- **Mitigación en `SecureVault2`:**
  - Todas las consultas en `UsuarioDAO`, `RolDAO`, `OrdenDAO`, `TokenRevocadoDAO` y `BitacoraDAO` usan `PreparedStatement` parametrizado con `?`.
  - Validación fail-closed mediante Primitivas de Dominio inmutables (`NombreUsuario`, `MontoOrden`, `NombreBeneficiario`, `DescripcionOrden` incluyendo bloqueo de `|`, `PinMfa` con `validarComoChars` y `RolSistema`).
- **Riesgo residual:** Bajo.

### 2. Control de acceso roto, falsificación de JWT y violación de SoD (Endric)
- **Bug:** Confiar en botones ocultos en JavaFX, aceptar el campo `alg` declarado por el cliente (`alg: "none"`), comparar firmas con `String.equals`, omitir revocación de sesión o permitir que `id_autorizador == id_solicitante`.
- **Vulnerabilidad:** Broken Access Control (`CWE-285` / `CWE-863`) y Improper Verification of Cryptographic Signature (`CWE-347`).
- **Amenaza:** Un `OPERADOR` altera el payload de su token a `AUDITOR` para leer bitácoras, reutiliza un token tras `LOGOUT`, o aprueba su propia orden financiera.
- **Riesgo:** Escalación de privilegios, fraude interno por colusión/auto-aprobación y acceso no autorizado a registros forenses.
- **OWASP:** `A01:2021` / `A01:2025 Broken Access Control`.
- **Mitigación en `SecureVault2`:**
  - `TokenUtil.extraerDatosSiEsValido(...)` usa `split("\\.", -1)`, verifica `HmacSHA256` con `MessageDigest.isEqual` (tiempo constante) **antes** de confiar en el payload, exige `alg="HS256"` y `typ="JWT"`, y valida expiración.
  - `ServicioAutenticacionCore.autenticarYAutorizar(...)` consulta `tokens_revocados` en MySQL y aplica `PoliticaRBAC` estricta en backend en cada petición.
  - Doble defensa de Segregación de Funciones (SoD): validación en `ServicioOrdenesServidor.resolverOrden(...)` (`403_SOD_VIOLATION`) y restricción `CHECK chk_segregacion_funciones` en `ordenes`.
  - **Corrección aplicada en Día 7:** `sql/02_usuario_menor_privilegio.sql` se restringió a `SELECT` únicamente en `roles` y `usuarios`.
- **Riesgo residual:** Bajo (pendiente re-aplicar `sql/02_usuario_menor_privilegio.sql` como `root` en MySQL local).

### 3. Sniffing / interceptación en red y criptografía de transporte (Endric)
- **Bug:** Enviar credenciales, PIN MFA, tokens JWT o montos en texto plano por Sockets TCP sin cifrado, o reutilizar IVs estáticos en AES.
- **Vulnerabilidad:** Cleartext Transmission of Sensitive Information (`CWE-319`) y cifrado sin autenticación de integridad (`CWE-327`).
- **Amenaza:** Un atacante en la misma red ejecuta sniffing pasivo (Wireshark) o ARP Spoofing para capturar contraseñas, tokens o datos financieros y suplantar sesiones.
- **Riesgo:** Robo de identidad (*Session Hijacking*), fuga de datos bancarios y pérdida de confidencialidad.
- **OWASP:** `A02:2021 Cryptographic Failures` (`A04:2025 Cryptographic Failures`).
- **Mitigación en `SecureVault2`:**
  - `ClienteTransporteHibrido` y `EnrutadorCore` implementan cifrado híbrido **bidireccional** (`RSA-2048` + clave efímera `AES-128` por petición + IV aleatorio distinto en ida y vuelta).
  - Cifrado en reposo en `OrdenDAO` mediante `CryptoAESUtil.cifrarEnReposo(...)` con `SV_AES_STORAGE_KEY` e IV aleatorio por columna.
- **Riesgo residual (recomendación futura):**
  - El transporte TCP actual (`8443`) no incluye capa **TLS 1.2** (metadatos como `GET_PUBLIC_KEY`, `iv`, nombres de campo JSON y errores del Proxy quedan visibles en red).
  - `CryptoAESUtil` usa `AES-128-CBC/PKCS5Padding` sin tag AEAD (`GCM` o HMAC *Encrypt-then-MAC*), y `CryptoRSAUtil` usa `PKCS1Padding` en lugar de `OAEPWithSHA-256AndMGF1Padding`.
  - `ConexionBD` usa `useSSL=false` en `127.0.0.1:3306`; habilitar `useSSL=true` para despliegues no locales.

### 4. Repudio, manipulación de órdenes y archivos maliciosos (Oscar)
- **Bug:** Persistir órdenes sin firma digital asimétrica, no revalidar la firma del solicitante al autorizar, permitir delimitadores `|` dentro de campos firmados o aceptar cualquier archivo (`.exe` renombrado a `.pdf`) sin validar firma binaria.
- **Vulnerabilidad:** Improper Integrity Verification (`CWE-345` / `CWE-354`) y Unrestricted Upload of File with Dangerous Type (`CWE-434`).
- **Amenaza:** Un solicitante niega haber emitido una orden millonaria, un atacante modifica 1 bit del monto/firma en tránsito, o sube un ejecutable malicioso con nombre con *path traversal* (`../../evil.exe`).
- **Riesgo:** Fraude financiero irrecuperable, imposibilidad de atribución legal y ejecución de malware en el equipo del Autorizador.
- **OWASP:** `A08:2021` / `A08:2025 Software and Data Integrity Failures`.
- **Mitigación en `SecureVault2`:**
  - Firma digital `SHA256withRSA` sobre cadena canónica en `GestorLlavesLocal` (solo carga la ruta `.key`, lee bytes en `SecretoSeguro` Read-Once y limpia con `Arrays.fill`).
  - `ServicioOrdenesServidor` verifica firma al crear, revalida firma del solicitante al listar y resolver (registrando `FIRMA_INVALIDA` si falla), exige PIN MFA + firma del Autorizador antes de actualizar con `AND estado = 'PENDIENTE'`.
  - Bloqueo de `|` en `DescripcionOrden` y `documentoRespaldo`, validación de nombre sin `..`/`/`/`\`, sanitización al guardar en `AutorizadorViewController` y validación de **Magic Bytes** (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt` UTF-8) tanto en cliente como en servidor.
- **Riesgo residual:** Bajo (las llaves privadas `.key` en disco son PKCS#8 en Base64 sin cifrado por contraseña; como mejora futura pueden migrarse a almacenes `PKCS#12` cifrados).

### 5. Manipulación o borrado de bitácoras forenses — *Tampering* (Oscar)
- **Bug:** Usar archivos de texto locales planos o conceder `UPDATE`/`DELETE` al usuario JDBC sobre `bitacora_seguridad`, o permitir que un evento sea editado sin evidencia criptográfica.
- **Vulnerabilidad:** Insufficient Logging Protection / Log Tampering (`CWE-778` / `CWE-117`).
- **Amenaza:** Un administrador corrupto o atacante con acceso a MySQL altera o elimina registros para borrar rastros de fraude o fuerza bruta.
- **Riesgo:** Pérdida de cadena de custodia, incumplimiento de auditoría y ocultamiento de incidentes.
- **OWASP:** `A09:2021` / `A09:2025 Security Logging and Monitoring Failures`.
- **Mitigación en `SecureVault2`:**
  - `BitacoraDAO` es estrictamente *append-only* (`SELECT`/`INSERT`, método `synchronized` + `UNIQUE KEY uq_bitacora_hash_anterior`), sanea `\n`, `\r` y `|` para evitar *Log Injection* y colisión en la cadena canónica.
  - Cada registro enlaza `hash_actual = SHA256(id_evento|timestamp_ms|usuario|accion|detalle|hash_anterior)` desde `GENESIS` (64 ceros).
  - `ServicioBitacoraCore.auditarBitacora(...)` detecta alteración de contenido o borrado de filas y no escribe encima si la cadena ya está rota (preserva evidencia forense); `AuditorViewController` resalta las filas comprometidas en rojo.
  - El usuario JDBC carece de `UPDATE`, `DELETE` y `DROP` sobre `bitacora_seguridad` (`ERROR 1142`).
  - `ServicioAutenticacionCore` ahora registra el `username` real en `VERIFY_MFA_FALLIDO` y distingue `TOKEN_INVALIDO` de `TOKEN_REVOCADO` sin registrar contraseñas, PINs ni tokens completos.
- **Riesgo residual:** Bajo (un atacante con `root` aún puede truncar y recomputar toda la cadena si no existe replicación externa WORM/SIEM).

### 6. DoS, Slowloris, fuerza bruta, secretos en RAM y dependencias desactualizadas (Oscar)
- **Bug:** Aceptar tramas ilimitadas sin timeout en sockets, no limitar peticiones por IP, permitir bypass directo al puerto `9090`, no bloquear intentos fallidos, guardar secretos en `String` inmutables o mantener librerías con CVEs conocidos.
- **Vulnerabilidad:** Uncontrolled Resource Consumption (`CWE-400`), Improper Authentication (`CWE-307`), Cleartext Storage in Memory (`CWE-316`) y Vulnerable Components (`CWE-1104`).
- **Amenaza:** Ráfagas DoS o "Ping de la Muerte" a nivel aplicación agotan memoria/hilos, fuerza bruta adivina contraseñas/PINs, volcados de memoria exponen secretos o CVEs en `mysql-connector-java` son explotados.
- **Riesgo:** Indisponibilidad del servicio, compromiso de cuentas y vulnerabilidad por cadena de suministro.
- **OWASP:** `A04:2021 Insecure Design`, `A05:2021 Security Misconfiguration`, `A06:2021 Vulnerable and Outdated Components`.
- **Mitigación en `SecureVault2`:**
  - `ProxyServer` usa pool acotado (`20` hilos), `LimitadorTasaIP` (`20 req / 10 s` → `429_RATE_LIMIT`), `LectorTramaSeguro` (`5 MB` → `413_TRAMA_MUY_GRANDE`) y `setSoTimeout(15000 ms)` anti-Slowloris.
  - `CoreServer` enlaza exclusivamente a `127.0.0.1:9090` y `ManejadorProxyServer` exige `SobreM2M` con `SV_ACCESS_KEY_ID`, ventana anti-replay de ±30 s y firma `HmacSHA256` (`MessageDigest.isEqual`).
  - `ControlIntentosLogin` bloquea 5 min tras 5 fallos; `AlmacenDesafiosMFA` expira en 120 s y permite máx. 3 intentos.
  - `SecretoSeguro`, `BufferPinSeguro`, `SesionCliente`, `GestorLlavesLocal` y `PinMfa.validarComoChars` usan `char[]`/`byte[]` limpiados con `Arrays.fill`.
- **Riesgo residual (recomendación futura):**
  - El canal M2M valida `timestamp` (±30 s) pero **no** almacena `nonce` en caché; un `SobreM2M` capturado dentro de la ventana de 30 s podría reenviarse.
  - Las librerías `libs/mysql-connector-java-8.0.20.jar` y `libs/gson-2.9.1.jar` deben actualizarse a versiones parcheadas compatibles con JDK 8 (p. ej. `mysql-connector-j-8.4+`/`9.x` y `gson-2.10.1+`) antes de producción.
  - La serialización JSON (`Gson` + `PayloadInterno` con `Map<String, String>`) genera `String` temporales en transporte; se minimiza su vida útil y nunca se imprimen en consola ni bitácora.

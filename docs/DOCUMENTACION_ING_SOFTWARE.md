# Documentación de Ingeniería de Software — SecureVault2

Este documento alinea los **Casos de Uso**, el **Diagrama de Casos de Uso** y los **Diagramas de Secuencia** con el código real implementado en `C:\ProyectosNetBeans\SecureVault2` (Java 8, JavaFX FXML, Proxy TCP, Core TCP/JDBC y MySQL de 5 tablas).

> **Referencia auxiliar:** Complementa los artefactos académicos de la carpeta auxiliar `ProyectoFinal` (`SecureVaultDocumentaciónBloqueA.docx` y `SecureVault_Diagramas.eapx`).

---

## 1. Diagrama de Casos de Uso

```mermaid
flowchart LR
    OP["Operador / Solicitante"]
    AU["Autorizador / Supervisor"]
    AD["Oficial de Seguridad / Auditor"]
    PX["SecureVault-Proxy2 (Firewall / M2M)"]
    CR["SecureVault-Server2 (Core)"]

    subgraph SV["Sistema SecureVault2"]
        CU01["CU-01: Autenticarse con MFA y Cerrar Sesión"]
        CU02["CU-02: Registrar y Firmar Orden Crítica"]
        CU03["CU-03: Consultar Mis Órdenes"]
        CU04["CU-04: Revisar Firma y Emitir Dictamen (MFA + No Repudio)"]
        CU05["CU-05: Consultar Bitácora de Seguridad"]
        CU06["CU-06: Ejecutar Auditoría Criptográfica SHA-256"]
        CU07["CU-07: Filtrado Perimetral y Canal M2M HMAC"]
    end

    OP --> CU01
    OP --> CU02
    OP --> CU03
    AU --> CU01
    AU --> CU04
    AD --> CU01
    AD --> CU05
    AD --> CU06

    CU01 -.->|"include"| CU07
    CU02 -.->|"include"| CU07
    CU04 -.->|"include"| CU07
    CU06 -.->|"include"| CU07
    PX --> CU07
    CU07 --> CR
```

---

## 2. Descripciones Detalladas de Casos de Uso

### CU-01 — Autenticarse con MFA y Cerrar Sesión
- **Actores:** `OPERADOR`, `AUTORIZADOR`, `AUDITOR`.
- **Precondiciones:** Usuario activo en `securevault2_db.usuarios` con hash `PBKDF2WithHmacSHA256`, salt y PIN MFA precargados; `CoreServer` (`9090`) y `ProxyServer` (`8443`) activos.
- **Clases involucradas:** `LoginView.fxml`, `LoginViewController`, `TecladoVirtualPane`, `BufferPinSeguro`, `SecretoSeguro`, `ServicioAuthCliente`, `ClienteTransporteHibrido`, `EnrutadorCore`, `ServicioAutenticacionCore`, `AlmacenDesafiosMFA`, `ControlIntentosLogin`, `TokenUtil`, `TokenRevocadoDAO`, `BitacoraDAO`.
- **Flujo principal:**
  1. El cliente solicita `GET_PUBLIC_KEY` (única petición sin cifrado previo) para obtener la llave pública RSA-2048 del Core.
  2. El usuario captura usuario y contraseña; `LoginViewController` extrae `char[]` de `campoPassword.getCharacters()` a `SecretoSeguro` y limpia el control.
  3. `ServicioAuthCliente.login(...)` envía `LOGIN` cifrado (RSA + AES-128/IV); el Core verifica `PBKDF2WithHmacSHA256`, emite `challengeId` (TTL 120 s, máx. 3 intentos) y registra `LOGIN_EXITOSO`.
  4. La UI muestra `TecladoVirtualPane` con dígitos mezclados aleatoriamente; el usuario captura su PIN de 6 dígitos en `BufferPinSeguro`.
  5. `ServicioAuthCliente.verificarMfa(...)` envía `VERIFY_MFA` cifrado; `ServicioAutenticacionCore` valida con `PinMfa.validarComoChars(...)`, consume el desafío, reinicia fallos, emite token `HS256` (TTL 15 min) con `jti`, registra `VERIFY_MFA_EXITOSO` y cifra la respuesta de vuelta.
  6. `SecureVaultCliente2` abre únicamente la vista FXML del rol firmado en el token.
  7. Al cerrar sesión, `LOGOUT` inserta el `jti` en `tokens_revocados`, registra `LOGOUT` y `SesionCliente.cerrar()` limpia el token en RAM.
- **Flujos alternos:** Credenciales inválidas/cuenta bloqueada (5 fallos → 5 min) o PIN MFA inválido → `401_NO_AUTORIZADO` + evento en bitácora (con `username` real si el desafío existía).

### CU-02 — Registrar y Firmar Orden Financiera Crítica
- **Actor:** `OPERADOR`.
- **Precondiciones:** Sesión activa con rol `OPERADOR` y archivo `operador1_privada.key` accesible localmente.
- **Clases involucradas:** `OperadorView.fxml`, `OperadorViewController`, `GestorLlavesLocal`, `ServicioOrdenesCliente`, `ServicioOrdenesServidor`, `OrdenDAO`, `MontoOrden`, `NombreBeneficiario`, `DescripcionOrden`, `FirmaDigitalUtil`, `CryptoAESUtil`.
- **Flujo principal:**
  1. El Operador selecciona su llave `.key` (`GestorLlavesLocal` guarda solo la ruta, no los bytes).
  2. Ingresa monto, beneficiario, descripción y referencia de texto o archivo adjunto (≤ 32 KB: `.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`). `OperadorViewController` valida extensión y **Magic Bytes** antes de codificar a Base64.
  3. `ServicioOrdenesCliente` normaliza monto a 2 decimales, arma `monto|beneficiario|descripcion|documentoRespaldo`, firma con `SHA256withRSA` borrando los bytes de la llave con `Arrays.fill`, y envía `CREAR_ORDEN` cifrado.
  4. `EnrutadorCore` valida token, revocación y rol `OPERADOR` (`PoliticaRBAC`).
  5. `ServicioOrdenesServidor` valida Primitivas de Dominio (rechazando `|` y saltos de línea), vuelve a validar nombre y **Magic Bytes** del adjunto, y verifica `SHA256withRSA` con la llave pública de `usuarios`.
  6. `OrdenDAO.insertarOrden(...)` cifra los 4 campos sensibles en reposo (`SV_AES_STORAGE_KEY` + IV aleatorio por campo) e inserta en `ordenes` en estado `'PENDIENTE'`. Se registra `CREAR_ORDEN` en bitácora.
- **Flujos alternos:** Firma inválida → `403_FIRMA_INVALIDA` + evento `FIRMA_INVALIDA`; Magic Bytes falsos / path traversal / `|` → `400_BAD_REQUEST`; rol distinto de `OPERADOR` → `403_ACCESO_DENEGADO`.

### CU-03 — Revisar Firma y Emitir Dictamen con No Repudio y SoD
- **Actor:** `AUTORIZADOR`.
- **Precondiciones:** Sesión activa con rol `AUTORIZADOR`, orden en estado `PENDIENTE` creada por otro usuario, y archivo `autorizador1_privada.key`.
- **Clases involucradas:** `AutorizadorView.fxml`, `AutorizadorViewController`, `TecladoVirtualPane`, `GestorLlavesLocal`, `ServicioOrdenesCliente`, `ServicioOrdenesServidor`, `OrdenDAO`.
- **Flujo principal:**
  1. `LISTAR_ORDENES` devuelve órdenes `PENDIENTE` descifradas con bandera `firmaSolicitanteValida` recalculada en el Core.
  2. El Autorizador puede guardar el adjunto (nombre sanitizado) y cargar su `.key`.
  3. Al pulsar Autorizar o Rechazar, se abre diálogo modal con `TecladoVirtualPane` para capturar el PIN MFA.
  4. `ServicioOrdenesCliente.resolverOrdenFirmada(...)` firma `idOrden|ESTADO|firmaSolicitante` con `SHA256withRSA` y envía `AUTORIZAR_ORDEN` o `RECHAZAR_ORDEN`.
  5. `ServicioOrdenesServidor.resolverOrden(...)` aplica **5 candados**: (1) existe y sigue `PENDIENTE`, (2) `idSolicitante != idAutorizador` (SoD), (3) revalida `firmaSolicitante` (registra `FIRMA_INVALIDA` si falla), (4) verifica PIN MFA con `PBKDF2`, (5) verifica `firmaAutorizador` (`SHA256withRSA`).
  6. `OrdenDAO.actualizarResolucionOrden(...)` ejecuta `UPDATE ... WHERE id_orden = ? AND estado = 'PENDIENTE'` y se registra `AUTORIZAR_ORDEN` / `RECHAZAR_ORDEN` en bitácora.
- **Flujos alternos:** Auto-aprobación → `403_SOD_VIOLATION` + evento `SOD_VIOLATION` (reforzado también por `chk_segregacion_funciones` en MySQL); PIN malo → `401_MFA_INVALIDO`; firma mala → `403_FIRMA_INVALIDA`.

### CU-04 — Consultar Bitácora y Ejecutar Auditoría Criptográfica SHA-256
- **Actor:** `AUDITOR`.
- **Precondiciones:** Sesión activa con rol `AUDITOR`.
- **Clases involucradas:** `AuditorView.fxml`, `AuditorViewController`, `ServicioBitacoraCliente`, `ServicioBitacoraCore`, `BitacoraDAO`, `EventoBitacora`, `ResultadoAuditoria`.
- **Flujo principal:**
  1. `CONSULTAR_BITACORA` retorna filas ordenadas por `id_evento ASC` (solo lectura).
  2. Al ejecutar `AUDITAR_BITACORA`, `ServicioBitacoraCore` recorre desde `HASH_GENESIS` (64 ceros) verificando enlace (`hash_anterior`) e integridad (`SHA-256` recalculado sobre `idEvento|timestampMs|usuario|accion|detalle|hashAnterior`).
  3. Si es íntegra, registra `AUDITAR_BITACORA` y responde banner verde.
  4. Si detecta alteración o eliminación, **no inserta encima** para preservar evidencia y devuelve `idsComprometidos`, `hashEsperado` y `hashEncontrado`; la UI muestra alerta crítica y resalta en rojo las filas comprometidas.

### CU-05 — Defensa Perimetral en Proxy y Canal M2M HMAC
- **Actores:** Clientes externos / `ProxyServer` / `CoreServer`.
- **Clases involucradas:** `ProxyServer`, `ManejadorClienteProxy`, `LimitadorTasaIP`, `LectorTramaSeguro`, `ConectorServer`, `HmacUtil`, `CoreServer`, `ManejadorProxyServer`.
- **Flujo principal:**
  1. `ManejadorClienteProxy` aplica `setSoTimeout(15000 ms)`, verifica `LimitadorTasaIP` (`20 req/10 s` → `429_RATE_LIMIT`) y lee la línea JSON con `LectorTramaSeguro` (`≤ 5 MB` → `413_TRAMA_MUY_GRANDE`).
  2. `ConectorServer` codifica la trama en Base64 dentro de `SobreM2M` (`SV_ACCESS_KEY_ID`, `timestamp`, `mensajeOriginal`) y firma con `HmacSHA256` usando `SV_PSK_SECRET`.
  3. `ManejadorProxyServer` en `127.0.0.1:9090` valida `accessKeyId` en tiempo constante, ventana anti-replay `±30 s` y firma HMAC en tiempo constante antes de entregar al `EnrutadorCore`.

---

## 3. Diagramas de Secuencia

### Secuencia 1 — Login + MFA + Emisión de Token (Cifrado Híbrido Bidireccional)

```mermaid
sequenceDiagram
    actor U as Usuario
    participant V as LoginViewController
    participant C as ClienteTransporteHibrido
    participant P as ProxyServer (8443)
    participant S as ManejadorProxyServer (9090)
    participant E as EnrutadorCore
    participant A as ServicioAutenticacionCore
    participant DB as MySQL (securevault2_db)

    U->>V: Ingresa usuario y contraseña
    V->>C: login(username, SecretoSeguro)
    C->>P: {"accion":"GET_PUBLIC_KEY"}
    P->>S: SobreM2M (AccessKey + ts + HMAC-SHA256)
    S->>E: procesarYSerializar(GET_PUBLIC_KEY)
    E-->>C: RespuestaServidor (llavePublicaRSA Core)

    C->>P: TramaCliente (claveAesCifradaRSA + iv + LOGIN cifrado)
    P->>S: SobreM2M firmado con HMAC-SHA256
    S->>E: descifrarTramaYRetenerClave()
    E->>A: login(username, passChars)
    A->>DB: SELECT usuarios + roles (PreparedStatement)
    DB-->>A: hash/salt PBKDF2
    A->>DB: INSERT bitacora_seguridad (LOGIN_EXITOSO)
    A-->>E: challengeId + expiraEnSeg
    E-->>C: TramaCliente respuesta (AES + IV nuevo)
    C-->>V: Muestra TecladoVirtualPane mezclado

    U->>V: Digita PIN MFA (6 dígitos)
    V->>C: verificarMfa(challengeId, SecretoSeguro)
    C->>P: TramaCliente (VERIFY_MFA cifrado)
    P->>S: SobreM2M firmado con HMAC-SHA256
    S->>E: descifrar + despachar
    E->>A: verificarMfa(challengeId, pinChars)
    A->>DB: INSERT bitacora_seguridad (VERIFY_MFA_EXITOSO)
    A-->>E: token HS256 (jti, rol, exp)
    E-->>C: TramaCliente respuesta (AES + IV nuevo)
    C-->>V: Abre vista FXML según rol (Operador / Autorizador / Auditor)
```

### Secuencia 2 — Emisión Firmada de Orden y Dictamen con No Repudio

```mermaid
sequenceDiagram
    actor OP as Operador
    actor AU as Autorizador
    participant OC as OperadorViewController
    participant AC as AutorizadorViewController
    participant E as EnrutadorCore
    participant SO as ServicioOrdenesServidor
    participant OD as OrdenDAO
    participant BD as BitacoraDAO / MySQL

    OP->>OC: Carga .key, llena orden y adjunta PDF/PNG/JPG/TXT
    OC->>OC: Valida extensión y Magic Bytes; firma SHA256withRSA
    OC->>E: CREAR_ORDEN cifrado (vía Proxy M2M)
    E->>SO: crearOrden(DatosToken, datos, firmaSolicitante)
    SO->>SO: Primitivas + bloqueo '|' + Magic Bytes + verify SHA256withRSA
    SO->>OD: insertarOrden (cifrado AES en reposo por columna)
    OD->>BD: INSERT ordenes (estado='PENDIENTE')
    SO->>BD: INSERT bitacora_seguridad (CREAR_ORDEN)
    E-->>OC: Respuesta cifrada (idOrden, PENDIENTE)

    AU->>AC: Actualiza pendientes
    AC->>E: LISTAR_ORDENES cifrado (vía Proxy M2M)
    E->>SO: listarOrdenes (revalida firmaSolicitante)
    SO-->>AC: Órdenes con firmaSolicitanteValida=true

    AU->>AC: Carga .key, pulsa Autorizar/Rechazar + PIN MFA virtual
    AC->>AC: Firma idOrden|ESTADO|firmaSolicitante (SHA256withRSA)
    AC->>E: AUTORIZAR_ORDEN / RECHAZAR_ORDEN cifrado
    E->>SO: resolverOrden (5 candados: estado, SoD, firmaOp, MFA, firmaAut)
    SO->>OD: UPDATE ordenes WHERE id_orden=? AND estado='PENDIENTE'
    SO->>BD: INSERT bitacora_seguridad (AUTORIZAR_ORDEN / RECHAZAR_ORDEN)
    E-->>AC: Respuesta cifrada de confirmación
```

### Secuencia 3 — Auditoría Criptográfica SHA-256 (*Anti-Tampering*)

```mermaid
sequenceDiagram
    actor AD as Auditor
    participant AV as AuditorViewController
    participant E as EnrutadorCore
    participant SB as ServicioBitacoraCore
    participant BD as BitacoraDAO / MySQL

    AD->>AV: Pulsa "Ejecutar Auditoría Criptográfica"
    AV->>E: AUDITAR_BITACORA cifrado (vía Proxy M2M)
    E->>E: Valida JWT + no revocado + rol AUDITOR (PoliticaRBAC)
    E->>SB: auditarBitacora(DatosToken)
    SB->>BD: SELECT ... FROM bitacora_seguridad ORDER BY id_evento ASC
    BD-->>SB: Lista EventoBitacora (desde GENESIS)
    SB->>SB: Recalcula SHA-256 y compara hash_anterior/hash_actual
    alt Cadena íntegra
        SB->>BD: INSERT bitacora_seguridad (AUDITAR_BITACORA)
        SB-->>AV: cadenaIntegra=true (banner verde)
    else Ruptura detectada (Tampering)
        SB-->>AV: cadenaIntegra=false + idsComprometidos (NO inserta encima)
        AV-->>AD: Alerta crítica + filas resaltadas en rojo
    end
```

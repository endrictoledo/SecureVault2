CREATE DATABASE IF NOT EXISTS securevault2_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE securevault2_db;

-- 1. TABLA: roles
CREATE TABLE IF NOT EXISTS roles (
    id_rol      TINYINT UNSIGNED NOT NULL AUTO_INCREMENT,
    nombre      VARCHAR(30)      NOT NULL,
    descripcion VARCHAR(180)     NOT NULL,
    PRIMARY KEY (id_rol),
    UNIQUE KEY uq_roles_nombre (nombre)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. TABLA: usuarios
CREATE TABLE IF NOT EXISTS usuarios (
    id_usuario         INT UNSIGNED     NOT NULL AUTO_INCREMENT,
    username           VARCHAR(50)      NOT NULL,
    nombre_completo    VARCHAR(120)     NOT NULL,
    password_hash      VARCHAR(128)     NOT NULL,
    password_salt      VARCHAR(64)      NOT NULL,
    pin_mfa_hash       VARCHAR(128)     NOT NULL,
    pin_mfa_salt       VARCHAR(64)      NOT NULL,
    id_rol             TINYINT UNSIGNED NOT NULL,
    llave_publica_rsa  TEXT             NOT NULL,
    activo             BOOLEAN          NOT NULL DEFAULT TRUE,
    fecha_creacion     TIMESTAMP        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id_usuario),
    UNIQUE KEY uq_usuarios_username (username),
    KEY idx_usuarios_rol (id_rol),
    CONSTRAINT fk_usuarios_rol
        FOREIGN KEY (id_rol) REFERENCES roles (id_rol)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. TABLA: ordenes
CREATE TABLE IF NOT EXISTS ordenes (
    id_orden                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    monto_cifrado                 TEXT            NOT NULL,
    beneficiario_cifrado          TEXT            NOT NULL,
    descripcion_cifrada           TEXT            NOT NULL,
    documento_respaldo_cifrado    LONGTEXT        NOT NULL,
    id_solicitante                INT UNSIGNED    NOT NULL,
    firma_solicitante             TEXT            NOT NULL,
    estado                        ENUM('PENDIENTE', 'AUTORIZADA', 'RECHAZADA') NOT NULL DEFAULT 'PENDIENTE',
    id_autorizador                INT UNSIGNED    NULL,
    firma_autorizador             TEXT            NULL,
    fecha_creacion                TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fecha_resolucion              TIMESTAMP       NULL,
    PRIMARY KEY (id_orden),
    KEY idx_ordenes_estado (estado),
    KEY idx_ordenes_solicitante (id_solicitante),
    KEY idx_ordenes_autorizador (id_autorizador),
    CONSTRAINT fk_ordenes_solicitante
        FOREIGN KEY (id_solicitante) REFERENCES usuarios (id_usuario)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ordenes_autorizador
        FOREIGN KEY (id_autorizador) REFERENCES usuarios (id_usuario)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT chk_segregacion_funciones
        CHECK (id_autorizador IS NULL OR id_autorizador <> id_solicitante)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. TABLA: tokens_revocados
CREATE TABLE IF NOT EXISTS tokens_revocados (
    token_id         VARCHAR(64)  NOT NULL,
    id_usuario       INT UNSIGNED NOT NULL,
    motivo           VARCHAR(100) NOT NULL DEFAULT 'LOGOUT',
    fecha_revocacion TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fecha_expiracion TIMESTAMP    NOT NULL,
    PRIMARY KEY (token_id),
    KEY idx_tokens_expiracion (fecha_expiracion),
    CONSTRAINT fk_tokens_usuario
        FOREIGN KEY (id_usuario) REFERENCES usuarios (id_usuario)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. TABLA: bitacora_seguridad
CREATE TABLE IF NOT EXISTS bitacora_seguridad (
    id_evento     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    fecha_hora    TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    timestamp_ms  BIGINT          NOT NULL,
    usuario       VARCHAR(50)     NOT NULL,
    accion        VARCHAR(60)     NOT NULL,
    detalle       TEXT            NOT NULL,
    hash_anterior CHAR(64)        NOT NULL,
    hash_actual   CHAR(64)        NOT NULL,
    PRIMARY KEY (id_evento),
    UNIQUE KEY uq_bitacora_hash_anterior (hash_anterior),
    KEY idx_bitacora_fecha (fecha_hora),
    KEY idx_bitacora_usuario (usuario)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Datos a insertar
-- 1) Los 3 roles obligatorios
INSERT INTO roles (id_rol, nombre, descripcion) VALUES
    (1, 'OPERADOR',    'Registra y firma solicitudes de ordenes financieras criticas. Prohibido aprobarlas.'),
    (2, 'AUTORIZADOR', 'Evalua ordenes pendientes, verifica firma del solicitante y autoriza/rechaza con MFA y firma RSA.'),
    (3, 'AUDITOR',     'Consulta la bitacora de seguridad y ejecuta la auditoria criptografica SHA-256 contra tampering.')
ON DUPLICATE KEY UPDATE
    descripcion = VALUES(descripcion);

-- 2) Los 3 usuarios de prueba, uno por cada rol que hay
-- NOTA DE SEGURIDAD: Los hashes y llaves RSA son marcadores temporales.
-- Nunca se escriben contraseñas en texto plano en SQL; se reemplazarán desde Java
-- con PBKDF2WithHmacSHA256 y llaves RSA-2048 reales en el Día 2/3.
INSERT INTO usuarios (
    id_usuario, username, nombre_completo,
    password_hash, password_salt,
    pin_mfa_hash, pin_mfa_salt,
    id_rol, llave_publica_rsa, activo
) VALUES
    (1, 'operador1',    'Carlos Operador',    'TEMP_HASH_OPERADOR',    'TEMP_SALT_OP',  'TEMP_PIN_OP',  'TEMP_PSALT_OP',  1, 'TEMP_RSA_PUB_OPERADOR',    TRUE),
    (2, 'autorizador1', 'Ana Autorizadora',   'TEMP_HASH_AUTORIZADOR', 'TEMP_SALT_AU',  'TEMP_PIN_AU',  'TEMP_PSALT_AU',  2, 'TEMP_RSA_PUB_AUTORIZADOR', TRUE),
    (3, 'auditor1',     'Luis Auditor',       'TEMP_HASH_AUDITOR',     'TEMP_SALT_AUD', 'TEMP_PIN_AUD', 'TEMP_PSALT_AUD', 3, 'TEMP_RSA_PUB_AUDITOR',     TRUE)
ON DUPLICATE KEY UPDATE
    nombre_completo = VALUES(nombre_completo),
    id_rol          = VALUES(id_rol),
    activo          = VALUES(activo);

-- 3) Registro Génesis (id_evento = 1) de la cadena SHA-256 en bitacora_seguridad
INSERT IGNORE INTO bitacora_seguridad (
    id_evento, timestamp_ms, usuario, accion, detalle, hash_anterior, hash_actual
) VALUES (
    1,
    1765841400000,
    'SYSTEM',
    'GENESIS',
    'Inicializacion segura de la bitacora forense SecureVault',
    REPEAT('0', 64),
    LOWER(SHA2(CONCAT_WS('|',
        1,
        1765841400000,
        'SYSTEM',
        'GENESIS',
        'Inicializacion segura de la bitacora forense SecureVault',
        REPEAT('0', 64)
    ), 256))
);
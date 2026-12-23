-- ============================================================================
-- SecureVault2 - Script de Verificación de Seguridad e Integridad de BD
-- Archivo: 04_verificar_seguridad.sql
-- Propósito: Comprobar (sin destruir datos) que las 5 tablas, la restricción
--            CHECK de Segregación de Funciones, los permisos de Menor
--            Privilegio y la cadena SHA-256 Génesis están correctos.
-- ============================================================================

USE securevault2_db;

-- 1. Verificar que existan exactamente las 5 tablas obligatorias en motor InnoDB
SELECT table_name, engine, table_collation
  FROM information_schema.tables
 WHERE table_schema = 'securevault2_db'
 ORDER BY table_name;

-- 2. Verificar la restricción CHECK de Segregación de Funciones en la tabla ordenes
--    (Prohíbe a nivel motor SQL que id_autorizador sea igual a id_solicitante)
SELECT constraint_name, table_name, constraint_type
  FROM information_schema.table_constraints
 WHERE constraint_schema = 'securevault2_db'
   AND constraint_type = 'CHECK'
 ORDER BY table_name, constraint_name;

-- 3. Verificar los permisos del usuario JDBC de Menor Privilegio
--    (Debe tener SOLO SELECT e INSERT en bitacora_seguridad; CERO UPDATE ni DELETE)
SHOW GRANTS FOR 'usuario_menor_privilegio'@'localhost';

-- 4. Verificar que los 3 usuarios semilla tengan su rol asignado y ya NO tengan
--    marcadores temporales ('TEMP_%') en sus hashes ni llaves públicas RSA
SELECT u.id_usuario,
       u.username,
       u.nombre_completo,
       r.nombre AS rol,
       u.activo,
       (u.password_hash NOT LIKE 'TEMP_%')     AS password_hash_real,
       (u.pin_mfa_hash NOT LIKE 'TEMP_%')      AS pin_mfa_hash_real,
       (u.llave_publica_rsa NOT LIKE 'TEMP_%') AS llave_publica_rsa_real
  FROM usuarios u
  INNER JOIN roles r ON u.id_rol = r.id_rol
 ORDER BY u.id_usuario;

-- 5. Verificar que los datos sensibles en 'ordenes' estén CIFRADOS EN REPOSO (ilegibles)
SELECT id_orden,
       LEFT(monto_cifrado, 32)        AS muestra_monto_cifrado,
       LEFT(beneficiario_cifrado, 32) AS muestra_beneficiario_cifrado,
       estado,
       id_solicitante,
       id_autorizador
  FROM ordenes
 ORDER BY id_orden DESC
 LIMIT 10;

-- 6. Verificar la integridad criptográfica del registro GENESIS (id_evento = 1)
--    Recalcula SHA-256 con la misma cadena canónica que usa BitacoraDAO.java
SELECT id_evento,
       hash_anterior,
       hash_actual,
       LOWER(SHA2(CONCAT_WS('|',
           id_evento,
           timestamp_ms,
           usuario,
           accion,
           detalle,
           hash_anterior
       ), 256)) AS hash_recalculado,
       (hash_actual = LOWER(SHA2(CONCAT_WS('|',
           id_evento,
           timestamp_ms,
           usuario,
           accion,
           detalle,
           hash_anterior
       ), 256))) AS genesis_integro
  FROM bitacora_seguridad
 WHERE id_evento = 1;

-- ============================================================================
-- PRUEBAS NEGATIVAS MANUALES (Ejecutar conectado en Workbench como
-- 'usuario_menor_privilegio'@'localhost', NO como root)
--
-- Cada una de las siguientes sentencias DEBE FALLAR con:
--   Error Code: 1142. UPDATE/DELETE command denied to user 'usuario_menor_privilegio'@'localhost'
--
--   UPDATE securevault2_db.bitacora_seguridad SET detalle = 'intento_alterar' WHERE id_evento = 1;
--   DELETE FROM securevault2_db.bitacora_seguridad WHERE id_evento = 1;
--   DELETE FROM securevault2_db.ordenes WHERE id_orden = 1;
--   UPDATE securevault2_db.roles SET nombre = 'ADMIN' WHERE id_rol = 1;
--   DROP TABLE securevault2_db.bitacora_seguridad;
-- ============================================================================

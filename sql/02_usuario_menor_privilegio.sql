CREATE USER IF NOT EXISTS 'usuario_menor_privilegio'@'localhost'
    IDENTIFIED BY 'CONTRASEÑA DE LA BASE DE DATOS';

REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'usuario_menor_privilegio'@'localhost';

GRANT SELECT, INSERT, UPDATE ON securevault2_db.roles TO 'usuario_menor_privilegio'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault2_db.usuarios TO 'usuario_menor_privilegio'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault2_db.ordenes TO 'usuario_menor_privilegio'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault2_db.tokens_revocados TO 'usuario_menor_privilegio'@'localhost';

GRANT SELECT, INSERT ON securevault2_db.bitacora_seguridad TO 'usuario_menor_privilegio'@'localhost';

FLUSH PRIVILEGES;

SHOW GRANTS FOR 'usuario_menor_privilegio'@'localhost';
/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dao;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Arrays;
import securevault.server2.red.Constantes;

/**
 * Fábrica de conexiones JDBC hacia MySQL (securevault2_db).
 * Reutilizada de DatabaseConnectionFactory.java del proyecto original.
 * Lee SV_DB_USER y SV_DB_PASS de Windows (usuario de menor privilegio, NUNCA root).
 */

/**
 *
 * @author endri
 */
public final class ConexionBD implements AutoCloseable {

    // Dirección de tu base de datos local en MySQL:
    // - 127.0.0.1:3306  -> tu propia computadora, puerto estándar de MySQL
    // - securevault2_db -> el nombre de tu base de datos
    // - useSSL=false & allowPublicKeyRetrieval=true -> evita un error clásico de MySQL 8
    //   con mysql-connector-java-8.0.20 al autenticar usuarios locales sin certificado SSL
    // - serverTimezone=UTC -> evita errores de zona horaria entre Windows y MySQL
    private static final String URL_MYSQL =
            "jdbc:mysql://127.0.0.1:3306/securevault2_db"
            + "?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";

    // Si MySQL está apagado, espera máximo 5 segundos antes de avisar el error (no se congela)
    private static final int TIMEOUT_LOGIN_SEG = 5;

    private final String usuario;
    // Guardamos la contraseña en char[] (NO en String) para poder borrarla con '\0' al cerrar
    private final char[] password;
    private volatile boolean cerrada;

    public ConexionBD() {
        // Leemos el usuario y contraseña desde variables de entorno de Windows
        String userEnv = System.getenv(Constantes.ENV_DB_USER);
        String passEnv = System.getenv(Constantes.ENV_DB_PASS);

        // Si falta alguna variable, detenemos el arranque de inmediato (fail-closed)
        if (userEnv == null || userEnv.trim().isEmpty() || passEnv == null || passEnv.isEmpty()) {
            throw new IllegalStateException(
                    "Faltan las variables de entorno " + Constantes.ENV_DB_USER
                    + " o " + Constantes.ENV_DB_PASS + " para conectar a MySQL.");
        }

        this.usuario = userEnv.trim();
        this.password = passEnv.toCharArray();
        this.cerrada = false;
        DriverManager.setLoginTimeout(TIMEOUT_LOGIN_SEG);
    }

    /**
     * Abre y devuelve una conexión nueva a MySQL usando el usuario de menor privilegio.
     * Quien la pida debe usarla dentro de un try-with-resources para que se cierre sola.
     */
    public Connection obtenerConexion() throws SQLException {
        if (cerrada) {
            throw new IllegalStateException("ConexionBD ya fue cerrada y sus credenciales limpiadas.");
        }
        // DriverManager pide String, pero solo existe un instante y nunca se guarda como atributo
        return DriverManager.getConnection(URL_MYSQL, usuario, new String(password));
    }

    // Al apagar el servidor, borramos la contraseña de la memoria RAM
    @Override
    public void close() {
        if (!cerrada) {
            Arrays.fill(password, '\0');
            cerrada = true;
        }
    }
}
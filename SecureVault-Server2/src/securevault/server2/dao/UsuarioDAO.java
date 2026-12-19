/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import securevault.server2.dominio.NombreUsuario;
import securevault.server2.modelo.Usuario;

/**
 * Acceso a datos (DAO) para las tablas 'usuarios' y 'roles'. Reutilizado de
 * UserRepository.java. TODAS las consultas usan PreparedStatement con '?' para
 * impedir Inyección SQL.
 */
/**
 *
 * @author endri
 */
public final class UsuarioDAO {

    // Consulta con INNER JOIN: trae los datos del usuario + el nombre de su rol en un solo viaje a MySQL.
    // El signo '?' es el hueco seguro donde JDBC colocará el username como TEXTO LITERAL (nunca como SQL).
    private static final String SQL_BUSCAR_POR_USERNAME
            = "SELECT u.id_usuario, u.username, u.nombre_completo, "
            + "       u.password_hash, u.password_salt, "
            + "       u.pin_mfa_hash, u.pin_mfa_salt, "
            + "       u.llave_publica_rsa, u.activo, "
            + "       r.nombre AS nombre_rol "
            + "  FROM usuarios u "
            + "  INNER JOIN roles r ON u.id_rol = r.id_rol "
            + " WHERE u.username = ?";

    private static final String SQL_BUSCAR_POR_ID
            = "SELECT u.id_usuario, u.username, u.nombre_completo, "
            + "       u.password_hash, u.password_salt, "
            + "       u.pin_mfa_hash, u.pin_mfa_salt, "
            + "       u.llave_publica_rsa, u.activo, "
            + "       r.nombre AS nombre_rol "
            + "  FROM usuarios u "
            + "  INNER JOIN roles r ON u.id_rol = r.id_rol "
            + " WHERE u.id_usuario = ?";

    private final ConexionBD conexionBD;

    public UsuarioDAO(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }

    /**
     * Busca un usuario por su NombreUsuario ya validado por la Primitiva de
     * Dominio. Devuelve el objeto Usuario si existe, o null si no se encontró.
     */
    public Usuario buscarPorUsername(NombreUsuario username) throws SQLException {
        if (username == null) {
            return null;
        }
        // try-with-resources cierra automáticamente Connection y PreparedStatement al terminar
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_BUSCAR_POR_USERNAME)) {

            // Rellenamos el hueco #1 ('?') de forma segura contra SQL Injection
            ps.setString(1, username.getValor());

            // Ejecutamos el SELECT y leemos la tabla de resultados (ResultSet)
            try (ResultSet rs = ps.executeQuery()) {
                // rs.next() avanza a la primera fila; si devuelve false, el usuario no existe
                if (!rs.next()) {
                    return null;
                }
                return mapearFila(rs);
            }
        }
    }

    /**
     * Busca un usuario por su ID numérico (útil para recuperar la llave pública
     * RSA del solicitante cuando el Autorizador revisa una orden).
     */
    public Usuario buscarPorId(int idUsuario) throws SQLException {
        if (idUsuario <= 0) {
            return null;
        }
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_BUSCAR_POR_ID)) {

            ps.setInt(1, idUsuario);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                return mapearFila(rs);
            }
        }
    }

    // Convierte la fila actual del ResultSet de MySQL en un objeto Usuario de Java
    private static Usuario mapearFila(ResultSet rs) throws SQLException {
        return new Usuario(
                rs.getInt("id_usuario"),
                NombreUsuario.of(rs.getString("username")),
                rs.getString("nombre_completo"),
                rs.getString("password_hash"),
                rs.getString("password_salt"),
                rs.getString("pin_mfa_hash"),
                rs.getString("pin_mfa_salt"),
                rs.getString("nombre_rol"),
                rs.getString("llave_publica_rsa"),
                rs.getBoolean("activo")
        );
    }
}

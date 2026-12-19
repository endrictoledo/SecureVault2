/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;

/**
 * Acceso a datos (DAO) para la tabla 'tokens_revocados' (lista negra de
 * sesiones cerradas). Reutilizado de RevokedTokenRepository.java. Cuando un
 * usuario hace LOGOUT, su token (jti) se inserta aquí para que nadie pueda
 * seguir usándolo aunque todavía no haya llegado su hora de expiración.
 */
/**
 *
 * @author endri
 */
public final class TokenRevocadoDAO {

    // Busca si existe una fila con ese token_id que todavía no haya expirado.
    // "SELECT 1 ... LIMIT 1" es la forma más rápida: no trae datos innecesarios, solo responde "sí/no".
    private static final String SQL_ESTA_REVOCADO
            = "SELECT 1 FROM tokens_revocados WHERE token_id = ? AND fecha_expiracion > NOW() LIMIT 1";

    // Inserta el token revocado. ON DUPLICATE KEY UPDATE evita un error si el usuario
    // pulsara LOGOUT dos veces seguidas con el mismo token.
    private static final String SQL_REVOCAR_TOKEN
            = "INSERT INTO tokens_revocados (token_id, id_usuario, motivo, fecha_expiracion) "
            + "VALUES (?, ?, ?, ?) "
            + "ON DUPLICATE KEY UPDATE motivo = VALUES(motivo)";

    private final ConexionBD conexionBD;

    public TokenRevocadoDAO(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }

    /**
     * Pregunta a MySQL si el jti (identificador único del token) está en la
     * lista negra. Devuelve true si fue revocado (debe rechazarse con 401), o
     * false si sigue libre.
     */
    public boolean estaRevocado(String tokenId) throws SQLException {
        if (tokenId == null || tokenId.trim().isEmpty()) {
            return true; // Ante la duda, rechazamos (fail-closed)
        }
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_ESTA_REVOCADO)) {

            ps.setString(1, tokenId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                // Si rs.next() es true, encontró el token en la lista negra -> ESTÁ REVOCADO
                return rs.next();
            }
        }
    }

    /**
     * Guarda un token en la lista negra (al hacer LOGOUT o detectar abuso).
     * fechaExpiracionMs es el campo 'exp' (en milisegundos) que viene dentro de
     * DatosToken.
     */
    public void revocarToken(String tokenId, int idUsuario, String motivo, long fechaExpiracionMs)
            throws SQLException {
        if (tokenId == null || tokenId.trim().isEmpty() || idUsuario <= 0) {
            throw new IllegalArgumentException("Datos inválidos para revocar el token.");
        }
        String motivoLimpio = (motivo == null || motivo.trim().isEmpty()) ? "LOGOUT" : motivo.trim();
        if (motivoLimpio.length() > 100) {
            motivoLimpio = motivoLimpio.substring(0, 100);
        }

        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_REVOCAR_TOKEN)) {

            ps.setString(1, tokenId.trim());
            ps.setInt(2, idUsuario);
            ps.setString(3, motivoLimpio);
            // Convertimos los milisegundos de Java a TIMESTAMP de MySQL
            ps.setTimestamp(4, new Timestamp(fechaExpiracionMs));

            // executeUpdate() se usa para INSERT / UPDATE (en lugar de executeQuery que es para SELECT)
            ps.executeUpdate();
        }
    }
}

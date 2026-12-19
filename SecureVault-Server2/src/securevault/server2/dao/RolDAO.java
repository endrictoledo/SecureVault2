/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import securevault.server2.dominio.RolSistema;
import securevault.server2.modelo.RegistroRol;

/**
 * DAO de solo lectura sobre la tabla 'roles' usando exclusivamente
 * PreparedStatement. Permite consultar roles por ID o por nombre validado con
 * la primitiva RolSistema.
 */
/**
 *
 * @author endri
 */
public final class RolDAO {

    private static final String SQL_BUSCAR_POR_ID
            = "SELECT id_rol, nombre, descripcion FROM roles WHERE id_rol = ?";

    private static final String SQL_BUSCAR_POR_NOMBRE
            = "SELECT id_rol, nombre, descripcion FROM roles WHERE nombre = ?";

    private final ConexionBD conexionBD;

    public RolDAO(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }

    // Busca un rol por su clave numérica (1=OPERADOR, 2=AUTORIZADOR, 3=AUDITOR)
    public RegistroRol buscarPorId(int idRol) throws SQLException {
        if (idRol <= 0) {
            return null;
        }
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_BUSCAR_POR_ID)) {
            ps.setInt(1, idRol);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? mapearFila(rs) : null;
            }
        }
    }

    // Busca un rol por su nombre ya validado con RolSistema
    public RegistroRol buscarPorNombre(RolSistema rol) throws SQLException {
        if (rol == null) {
            return null;
        }
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_BUSCAR_POR_NOMBRE)) {
            ps.setString(1, rol.getValor());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? mapearFila(rs) : null;
            }
        }
    }

    private static RegistroRol mapearFila(ResultSet rs) throws SQLException {
        return new RegistroRol(
                rs.getInt("id_rol"),
                RolSistema.of(rs.getString("nombre")),
                rs.getString("descripcion")
        );
    }

    
}

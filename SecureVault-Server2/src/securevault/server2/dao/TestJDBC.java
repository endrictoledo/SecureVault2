/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import securevault.server2.dominio.NombreUsuario;
import securevault.server2.modelo.Usuario;
import securevault.server2.seguridad.DatosToken;
import securevault.server2.seguridad.TokenUtil;

/**
 *
 * @author endri
 */
public final class TestJDBC {

    public static void main(String[] args) throws Exception {
        System.out.println("=== Pruebas JDBC (Usuario Menor Privilegio + PreparedStatement) ===");

        try (ConexionBD conexionBD = new ConexionBD()) {
            UsuarioDAO usuarioDAO = new UsuarioDAO(conexionBD);
            TokenRevocadoDAO tokenDAO = new TokenRevocadoDAO(conexionBD);

            // 1) Buscar a operador1 en securevault2_db (JOIN usuarios + roles)
            Usuario op = usuarioDAO.buscarPorUsername(NombreUsuario.of("operador1"));
            if (op == null || !"OPERADOR".equals(op.getRol())) {
                throw new AssertionError("No se encontró operador1 con rol OPERADOR en MySQL.");
            }
            System.out.println("[OK] Usuario leído de MySQL: " + op.getNombreCompleto()
                    + " | Rol=" + op.getRol() + " | Activo=" + op.isActivo());

            // 2) Buscar usuario inexistente -> debe regresar null sin fallar
            Usuario fantasma = usuarioDAO.buscarPorUsername(NombreUsuario.of("usuario_inexistente"));
            if (fantasma != null) {
                throw new AssertionError("Un usuario inexistente debió devolver null.");
            }
            System.out.println("[OK] Usuario inexistente devuelve null limpiamente.");

            // 3) Probar lista negra de tokens_revocados con un token real de TokenUtil
            String token = TokenUtil.generarToken(op.getIdUsuario(), op.getUsername().getValor(), op.getRol());
            DatosToken datos = TokenUtil.extraerDatosSiEsValido(token);

            if (tokenDAO.estaRevocado(datos.getJti())) {
                throw new AssertionError("El token recién creado NO debería estar revocado.");
            }
            tokenDAO.revocarToken(datos.getJti(), datos.getIdUsuario(), "PRUEBA_DIA3", datos.getExp());
            if (!tokenDAO.estaRevocado(datos.getJti())) {
                throw new AssertionError("Después de revocarlo, el token SÍ debe aparecer revocado.");
            }
            System.out.println("[OK] Revocación de token (jti=" + datos.getJti() + ") guardada y comprobada.");

            // 4) Comprobar desde Java que MySQL BLOQUEA DELETE en bitacora_seguridad (Menor Privilegio)
            try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement("DELETE FROM bitacora_seguridad WHERE id_evento = ?")) {
                ps.setInt(1, 1);
                ps.executeUpdate();
                throw new AssertionError("¡PELIGRO! El usuario JDBC NO debería tener permiso DELETE en bitácora.");
            } catch (SQLException esperado) {
                System.out.println("[OK] Menor Privilegio comprobado desde Java (MySQL bloqueó DELETE): "
                        + esperado.getMessage());
            }
        }

        System.out.println("=== [EXITO] Bloque 3C verificado al 100% contra MySQL ===");
    }
}

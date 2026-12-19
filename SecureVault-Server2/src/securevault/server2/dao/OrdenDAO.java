/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.dao;

import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import securevault.server2.modelo.OrdenFinanciera;
import securevault.server2.seguridad.CryptoAESUtil;

/**
 *
 * @author endri
 */
/**
 * DAO de la tabla 'ordenes' con PreparedStatement y Cifrado en Reposo (AES-128
 * + IV por campo). Cumple con el PDF del profesor (Pág. 3): cifra campos
 * sensibles antes de persistirlos en MySQL.
 */
public class OrdenDAO {

    private static final String SQL_INSERTAR
            = "INSERT INTO ordenes ("
            + "    monto_cifrado, beneficiario_cifrado, descripcion_cifrada, documento_respaldo_cifrado, "
            + "    id_solicitante, firma_solicitante, estado"
            + ") VALUES (?, ?, ?, ?, ?, ?, 'PENDIENTE')";

    private static final String SQL_BASE_SELECT
            = "SELECT o.id_orden, o.monto_cifrado, o.beneficiario_cifrado, o.descripcion_cifrada, "
            + "       o.documento_respaldo_cifrado, o.id_solicitante, u.username AS username_solicitante, "
            + "       o.firma_solicitante, o.estado, o.id_autorizador, o.firma_autorizador, "
            + "       o.fecha_creacion, o.fecha_resolucion "
            + "  FROM ordenes o "
            + "  INNER JOIN usuarios u ON o.id_solicitante = u.id_usuario ";

    private static final String SQL_LISTAR_POR_SOLICITANTE
            = SQL_BASE_SELECT + "WHERE o.id_solicitante = ? ORDER BY o.id_orden DESC";

    private static final String SQL_LISTAR_PENDIENTES
            = SQL_BASE_SELECT + "WHERE o.estado = 'PENDIENTE' ORDER BY o.id_orden ASC";

    private static final String SQL_OBTENER_POR_ID
            = SQL_BASE_SELECT + "WHERE o.id_orden = ?";

    private static final String SQL_ACTUALIZAR_RESOLUCION
            = "UPDATE ordenes "
            + "   SET estado = ?, id_autorizador = ?, firma_autorizador = ?, fecha_resolucion = NOW() "
            + " WHERE id_orden = ? AND estado = 'PENDIENTE'";

    private final ConexionBD conexionBD;

    public OrdenDAO(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }

    /**
     * Cifra los 4 campos sensibles en reposo (cada uno con su propio IV
     * aleatorio) e inserta la orden en MySQL devolviendo el id_orden
     * autogenerado.
     */
    public long insertarOrden(String montoPlano, String beneficiarioPlano, String descripcionPlana,
            String documentoPlano, int idSolicitante, String firmaSolicitante)
            throws SQLException, GeneralSecurityException {

        // 1. Cifrado en reposo ANTES de tocar MySQL (usando SV_AES_STORAGE_KEY)
        String montoCifrado = CryptoAESUtil.cifrarEnReposo(montoPlano);
        String beneficiarioCifrado = CryptoAESUtil.cifrarEnReposo(beneficiarioPlano);
        String descripcionCifrada = CryptoAESUtil.cifrarEnReposo(descripcionPlana);
        String documentoCifrado = CryptoAESUtil.cifrarEnReposo(documentoPlano);

        // 2. Inserción parametrizada pidiendo a MySQL la llave primaria autogenerada
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_INSERTAR, Statement.RETURN_GENERATED_KEYS)) {

            ps.setString(1, montoCifrado);
            ps.setString(2, beneficiarioCifrado);
            ps.setString(3, descripcionCifrada);
            ps.setString(4, documentoCifrado);
            ps.setInt(5, idSolicitante);
            ps.setString(6, firmaSolicitante);
            ps.executeUpdate();

            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (!keys.next()) {
                    throw new SQLException("MySQL no devolvió el id_orden generado.");
                }
                return keys.getLong(1);
            }
        }
    }

    /**
     * Lista las órdenes creadas por un Operador específico (descifradas al
     * vuelo desde MySQL).
     */
    public List<OrdenFinanciera> listarOrdenesPorSolicitante(int idSolicitante)
            throws SQLException, GeneralSecurityException {
        List<OrdenFinanciera> lista = new ArrayList<>();
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_LISTAR_POR_SOLICITANTE)) {
            ps.setInt(1, idSolicitante);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    lista.add(mapearYDescifrar(rs));
                }
            }
        }
        return lista;
    }

    /**
     * Lista todas las órdenes en estado PENDIENTE para que el Autorizador las
     * evalúe.
     */
    public List<OrdenFinanciera> listarOrdenesPendientes()
            throws SQLException, GeneralSecurityException {
        List<OrdenFinanciera> lista = new ArrayList<>();
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_LISTAR_PENDIENTES); ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                lista.add(mapearYDescifrar(rs));
            }
        }
        return lista;
    }

    /**
     * Obtiene una orden por su ID y descifra sus 4 campos sensibles para
     * revalidar firmas.
     */
    public OrdenFinanciera obtenerOrdenPorId(long idOrden)
            throws SQLException, GeneralSecurityException {
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_OBTENER_POR_ID)) {
            ps.setLong(1, idOrden);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                return mapearYDescifrar(rs);
            }
        }
    }

    /**
     * Registra la resolución final ('AUTORIZADA' o 'RECHAZADA') junto con el
     * autorizador y su firma RSA (No Repudio). Devuelve true si se actualizó
     * exactamente 1 fila.
     */
    public boolean actualizarResolucionOrden(long idOrden, String estadoDecision, int idAutorizador,
            String firmaAutorizador) throws SQLException {

        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_ACTUALIZAR_RESOLUCION)) {
            ps.setString(1, estadoDecision);
            ps.setInt(2, idAutorizador);
            ps.setString(3, firmaAutorizador);
            ps.setLong(4, idOrden);
            int filasAfectadas = ps.executeUpdate();
            return filasAfectadas == 1;
        }
    }

    // Lee la fila de MySQL y descifra los 4 campos sensibles usando SV_AES_STORAGE_KEY
    private static OrdenFinanciera mapearYDescifrar(ResultSet rs)
            throws SQLException, GeneralSecurityException {

        String monto = CryptoAESUtil.descifrarEnReposo(rs.getString("monto_cifrado"));
        String beneficiario = CryptoAESUtil.descifrarEnReposo(rs.getString("beneficiario_cifrado"));
        String descripcion = CryptoAESUtil.descifrarEnReposo(rs.getString("descripcion_cifrada"));
        String documento = CryptoAESUtil.descifrarEnReposo(rs.getString("documento_respaldo_cifrado"));

        // id_autorizador puede ser NULL en MySQL mientras la orden esté PENDIENTE
        int idAutRaw = rs.getInt("id_autorizador");
        Integer idAutorizador = rs.wasNull() ? null : Integer.valueOf(idAutRaw);

        Timestamp fCreacion = rs.getTimestamp("fecha_creacion");
        Timestamp fResolucion = rs.getTimestamp("fecha_resolucion");

        return new OrdenFinanciera(
                rs.getLong("id_orden"),
                monto,
                beneficiario,
                descripcion,
                documento,
                rs.getInt("id_solicitante"),
                rs.getString("username_solicitante"),
                rs.getString("firma_solicitante"),
                rs.getString("estado"),
                idAutorizador,
                rs.getString("firma_autorizador"),
                fCreacion != null ? fCreacion.toString() : "",
                fResolucion != null ? fResolucion.toString() : ""
        );
    }
}

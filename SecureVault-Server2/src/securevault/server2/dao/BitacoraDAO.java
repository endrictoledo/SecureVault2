package securevault.server2.dao;

import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import securevault.server2.modelo.EventoBitacora;
import securevault.server2.seguridad.HashUtil;

/**
 * DAO estrictamente APPEND-ONLY (solo SELECT e INSERT con PreparedStatement)
 * sobre 'bitacora_seguridad'. Nunca ejecuta UPDATE ni DELETE (bloqueados
 * también por MySQL para usuario_menor_privilegio).
 */
public final class BitacoraDAO {

    // Hash Génesis: 64 ceros exactos (usado como hash_anterior del primer eslabón)
    public static final String HASH_GENESIS
            = "0000000000000000000000000000000000000000000000000000000000000000";

    private static final String SQL_ULTIMO_EVENTO
            = "SELECT id_evento, hash_actual FROM bitacora_seguridad ORDER BY id_evento DESC LIMIT 1";

    private static final String SQL_INSERTAR_EVENTO
            = "INSERT INTO bitacora_seguridad ("
            + "    id_evento, fecha_hora, timestamp_ms, usuario, accion, detalle, hash_anterior, hash_actual"
            + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String SQL_LISTAR_ASC
            = "SELECT id_evento, fecha_hora, timestamp_ms, usuario, accion, detalle, hash_anterior, hash_actual "
            + "  FROM bitacora_seguridad ORDER BY id_evento ASC";

    private final ConexionBD conexionBD;

    public BitacoraDAO(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }

    /**
     * Inserta un nuevo evento encadenado con SHA-256. 'synchronized' impide que
     * dos hilos simultáneos lean el mismo último hash y rompan la cadena.
     */
    public synchronized void registrarEvento(String usuario, String accion, String detalle) {
        String userSeguro = limpiarTexto(usuario, "SISTEMA", 50);
        String accionSegura = limpiarTexto(accion, "EVENTO", 60);
        String detalleSeguro = limpiarTexto(detalle, accionSegura, 2000);

        try (Connection conn = conexionBD.obtenerConexion()) {
            // 1. Obtener el último id_evento y su hash_actual (o partir de GENESIS si la tabla estuviera vacía)
            long siguienteId = 1L;
            String hashAnterior = HASH_GENESIS;
            try (PreparedStatement psUltimo = conn.prepareStatement(SQL_ULTIMO_EVENTO); ResultSet rs = psUltimo.executeQuery()) {
                if (rs.next()) {
                    siguienteId = rs.getLong("id_evento") + 1L;
                    hashAnterior = rs.getString("hash_actual").toLowerCase();
                }
            }

            // 2. Generar timestamp exacto en milisegundos (inmune a zonas horarias) y calcular SHA-256
            long timestampMs = System.currentTimeMillis();
            String cadenaCanonica = siguienteId + "|" + timestampMs + "|" + userSeguro
                    + "|" + accionSegura + "|" + detalleSeguro + "|" + hashAnterior;
            String hashActual = HashUtil.sha256Hex(cadenaCanonica);

            // 3. Insertar con PreparedStatement (estrictamente INSERT)
            try (PreparedStatement psInsert = conn.prepareStatement(SQL_INSERTAR_EVENTO)) {
                psInsert.setLong(1, siguienteId);
                psInsert.setTimestamp(2, new Timestamp(timestampMs));
                psInsert.setLong(3, timestampMs);
                psInsert.setString(4, userSeguro);
                psInsert.setString(5, accionSegura);
                psInsert.setString(6, detalleSeguro);
                psInsert.setString(7, hashAnterior);
                psInsert.setString(8, hashActual);
                psInsert.executeUpdate();
            }
        } catch (SQLException | GeneralSecurityException ex) {
            // Nunca detenemos el servidor por un fallo de log, pero lo reportamos en consola
            System.err.println("[Core][BITACORA][ERROR] No se pudo registrar evento "
                    + accionSegura + ": " + ex.getMessage());
        }
    }

    /**
     * Devuelve todos los registros en orden estricto ASC (desde id_evento = 1
     * hasta el final) para consulta del Auditor y verificación de la cadena
     * SHA-256.
     */
    public List<EventoBitacora> listarBitacora() throws SQLException {
        List<EventoBitacora> lista = new ArrayList<>();
        try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(SQL_LISTAR_ASC); ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                Timestamp ts = rs.getTimestamp("fecha_hora");
                lista.add(new EventoBitacora(
                        rs.getLong("id_evento"),
                        ts != null ? ts.toString() : "",
                        rs.getLong("timestamp_ms"),
                        rs.getString("usuario"),
                        rs.getString("accion"),
                        rs.getString("detalle"),
                        rs.getString("hash_anterior"),
                        rs.getString("hash_actual")
                ));
            }
        }
        return lista;
    }

    // Limpia saltos de línea (evita Log Injection) y '|' (protege la cadena canónica SHA-256)
    private static String limpiarTexto(String raw, String valorDefault, int maxLen) {
        if (raw == null || raw.trim().isEmpty()) {
            return valorDefault;
        }
        String limpio = raw.trim().replace('\n', ' ').replace('\r', ' ').replace('|', '/');
        return limpio.length() > maxLen ? limpio.substring(0, maxLen) : limpio;
    }
}

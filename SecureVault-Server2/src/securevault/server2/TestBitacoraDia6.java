/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2;

import securevault.server2.dao.BitacoraDAO;
import securevault.server2.dao.ConexionBD;
import securevault.server2.modelo.RespuestaServidor;
import securevault.server2.modelo.ResultadoAuditoria;
import securevault.server2.seguridad.DatosToken;
import securevault.server2.seguridad.ServicioBitacoraCore;

/**
 * Prueba local del Día 6 (Bitácora encadenada SHA-256 y detección de
 * Tampering).
 */
/**
 *
 * @author endri
 */
public final class TestBitacoraDia6 {

    public static void main(String[] args) throws Exception {
        System.out.println("=== PRUEBA DE BITACORA FORENSE SHA-256 (DIA 6) ===\n");

        try (ConexionBD conexionBD = new ConexionBD()) {
            BitacoraDAO bitacoraDAO = new BitacoraDAO(conexionBD);
            ServicioBitacoraCore servicio = new ServicioBitacoraCore(bitacoraDAO);

            // 1) Insertar 3 eventos de prueba encadenados con SHA-256
            bitacoraDAO.registrarEvento("operador1", "LOGIN_EXITOSO", "Prueba Dia 6 - evento 1");
            bitacoraDAO.registrarEvento("operador1", "CREAR_ORDEN", "Prueba Dia 6 - evento 2");
            bitacoraDAO.registrarEvento("autorizador1", "AUTORIZAR_ORDEN", "Prueba Dia 6 - evento 3");
            System.out.println("[OK] 3 eventos encadenados registrados en bitacora_seguridad.");

            // 2) Ejecutar AUDITAR_BITACORA como AUDITOR
            DatosToken tokenAuditor = new DatosToken(
                    3, "auditor1", "AUDITOR", "jti-aud", System.currentTimeMillis() + 60000);
            RespuestaServidor resp = servicio.auditarBitacora(tokenAuditor);
            ResultadoAuditoria res = (ResultadoAuditoria) resp.getDatos();

            System.out.println("Resultado auditoría -> cadenaIntegra = " + res.isCadenaIntegra());
            System.out.println("Total registros verificados: " + res.getTotalRegistros());
            System.out.println("Mensaje: " + res.getMensajeDetalle());

            if (!res.isCadenaIntegra()) {
                System.err.println("[ALERTA] Primer registro alterado: ID #" + res.getIdPrimerRegistroAlterado());
                System.err.println("  Hash esperado  : " + res.getHashEsperado());
                System.err.println("  Hash encontrado: " + res.getHashEncontrado());
                System.err.println("  IDs comprometidos: " + res.getIdsComprometidos());
            } else {
                System.out.println("\n[EXITO] Cadena SHA-256 100% INTEGRA desde el registro GENESIS.");
                System.out.println("Ahora puedes hacer el simulacro de Tampering como root en Workbench:");
                System.out.println("  UPDATE securevault2_db.bitacora_seguridad SET detalle = 'ALTERADO' WHERE id_evento = 2;");
                System.out.println("Y volver a correr TestBitacoraDia6 para ver la alerta en ID #2 (luego restaura el detalle original).");
            }
        }
    }
}

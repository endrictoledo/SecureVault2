/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import securevault.server2.dao.BitacoraDAO;
import securevault.server2.modelo.EventoBitacora;
import securevault.server2.modelo.RespuestaServidor;
import securevault.server2.modelo.ResultadoAuditoria;

/**
 * Servicio forense del rol AUDITOR:
 * - CONSULTAR_BITACORA: devuelve el historial completo de bitacora_seguridad.
 * - AUDITAR_BITACORA: recorre toda la cadena SHA-256 comprobando:
 *     1) Continuidad de enlace (hash_anterior == hash_actual previo, o 64 ceros en fila 1)
 *     2) Integridad de contenido (SHA-256 recalculado == hash_actual guardado)
 */

/**
 *
 * @author endri
 */
public final class ServicioBitacoraCore {

    private final BitacoraDAO bitacoraDAO;

    public ServicioBitacoraCore(BitacoraDAO bitacoraDAO) {
        this.bitacoraDAO = bitacoraDAO;
    }

    public RespuestaServidor consultarBitacora(DatosToken datosToken) {
        try {
            List<EventoBitacora> eventos = bitacoraDAO.listarBitacora();
            return RespuestaServidor.ok("Bitácora de seguridad consultada correctamente.", eventos);
        } catch (SQLException ex) {
            System.err.println("[Core][ERROR] Error al consultar bitácora: " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_BD", "No se pudo consultar la bitácora.");
        }
    }

    /**
     * Ejecuta la auditoría criptográfica completa de bitacora_seguridad (Prueba 2 Anti-Tampering).
     */
    public RespuestaServidor auditarBitacora(DatosToken datosToken) {
        try {
            List<EventoBitacora> eventos = bitacoraDAO.listarBitacora();
            if (eventos.isEmpty()) {
                ResultadoAuditoria vacio = new ResultadoAuditoria(
                        false, 0, null, BitacoraDAO.HASH_GENESIS, "VACIO",
                        "ALERTA DE TAMPERING: la bitácora no contiene registros (ni siquiera GENESIS).",
                        new ArrayList<Long>());
                return RespuestaServidor.ok("Auditoría completada con alerta.", vacio);
            }

            List<Long> idsComprometidos = new ArrayList<>();
            Long primerIdAlterado = null;
            String primerHashEsperado = null;
            String primerHashEncontrado = null;
            String motivoPrimero = null;

            // El primer eslabón DEBE apuntar al Hash Génesis (64 ceros)
            String hashAnteriorEsperado = BitacoraDAO.HASH_GENESIS;

            for (EventoBitacora ev : eventos) {
                boolean enlaceOk = hashAnteriorEsperado.equalsIgnoreCase(ev.getHashAnterior());
                String hashRecalculado = HashUtil.sha256Hex(ev.obtenerCadenaCanonicaHash());
                boolean contenidoOk = hashRecalculado.equalsIgnoreCase(ev.getHashActual());

                if (!enlaceOk || !contenidoOk) {
                    idsComprometidos.add(ev.getIdEvento());
                    if (primerIdAlterado == null) {
                        primerIdAlterado = ev.getIdEvento();
                        if (!enlaceOk) {
                            primerHashEsperado = hashAnteriorEsperado;
                            primerHashEncontrado = ev.getHashAnterior();
                            motivoPrimero = "Ruptura de enlace (hash_anterior alterado o fila previa eliminada) en registro ID #"
                                    + ev.getIdEvento();
                        } else {
                            primerHashEsperado = hashRecalculado;
                            primerHashEncontrado = ev.getHashActual();
                            motivoPrimero = "Alteración de contenido (Tampering) detectada en registro ID #"
                                    + ev.getIdEvento();
                        }
                    }
                }
                // Para la siguiente fila, su hash_anterior deberá ser igual al hash_actual de esta fila
                hashAnteriorEsperado = ev.getHashActual() != null ? ev.getHashActual().toLowerCase() : "";
            }

            boolean integra = idsComprometidos.isEmpty();
            String mensaje = integra
                    ? "CADENA ÍNTEGRA: " + eventos.size() + " registros verificados sin alteraciones."
                    : "ALERTA DE TAMPERING DETECTADA: " + motivoPrimero;

            // Registramos la propia ejecución de la auditoría en la bitácora
            // (si la cadena ya estaba rota, NO insertamos encima para no tapar la evidencia forense)
            if (integra) {
                bitacoraDAO.registrarEvento(
                        datosToken.getUsername(),
                        "AUDITAR_BITACORA",
                        "Auditoría SHA-256 aprobada (" + eventos.size() + " registros íntegros)");
            } else {
                System.err.println("[Core][ALERTA TAMPERING] " + mensaje);
            }

            ResultadoAuditoria resultado = new ResultadoAuditoria(
                    integra,
                    eventos.size(),
                    primerIdAlterado,
                    primerHashEsperado,
                    primerHashEncontrado,
                    mensaje,
                    idsComprometidos);

            return RespuestaServidor.ok(mensaje, resultado);

        } catch (SQLException | GeneralSecurityException ex) {
            System.err.println("[Core][ERROR] Error durante auditoría SHA-256: " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_AUDITORIA", "Error al auditar la bitácora.");
        }
    }
}
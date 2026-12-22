package securevault.cliente2.seguridad;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import securevault.cliente2.modelo.EventoBitacoraCliente;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.modelo.ResultadoAuditoriaCliente;
import securevault.cliente2.red.ClienteTransporteHibrido;
import securevault.cliente2.red.Constantes;

/**
 * Servicio del Cliente para el rol AUDITOR: envía CONSULTAR_BITACORA y
 * AUDITAR_BITACORA cifrados hacia localhost:8443 (Proxy).
 */
public final class ServicioBitacoraCliente {

    private final ClienteTransporteHibrido transporte;

    public ServicioBitacoraCliente(ClienteTransporteHibrido transporte) {
        this.transporte = transporte;
    }

    public List<EventoBitacoraCliente> consultarBitacora(SesionCliente sesion)
            throws IOException, GeneralSecurityException {

        char[] tokenChars = sesion.copiarTokenChars();
        RespuestaServidor resp;
        try {
            resp = transporte.enviarCifrado(Constantes.ACCION_CONSULTAR_BITACORA, tokenChars, null, null);
        } finally {
            Arrays.fill(tokenChars, '\0');
        }

        if (resp == null || !resp.isExito()) {
            throw new IOException(extraerError(resp, "No se pudo consultar la bitácora."));
        }

        List<EventoBitacoraCliente> lista = new ArrayList<>();
        if (resp.getDatos() instanceof List) {
            for (Object item : (List<?>) resp.getDatos()) {
                if (item instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> m = (Map<String, Object>) item;
                    long id = m.get("idEvento") instanceof Number
                            ? ((Number) m.get("idEvento")).longValue() : 0L;
                    lista.add(new EventoBitacoraCliente(
                            id,
                            texto(m.get("fechaHora")),
                            texto(m.get("usuario")),
                            texto(m.get("accion")),
                            texto(m.get("detalle")),
                            texto(m.get("hashAnterior")),
                            texto(m.get("hashActual"))
                    ));
                }
            }
        }
        return lista;
    }

    public ResultadoAuditoriaCliente auditarBitacora(SesionCliente sesion)
            throws IOException, GeneralSecurityException {

        char[] tokenChars = sesion.copiarTokenChars();
        RespuestaServidor resp;
        try {
            resp = transporte.enviarCifrado(Constantes.ACCION_AUDITAR_BITACORA, tokenChars, null, null);
        } finally {
            Arrays.fill(tokenChars, '\0');
        }

        if (resp == null || !resp.isExito() || !(resp.getDatos() instanceof Map)) {
            throw new IOException(extraerError(resp, "No se pudo ejecutar la auditoría SHA-256."));
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) resp.getDatos();

        boolean integra = Boolean.TRUE.equals(m.get("cadenaIntegra"));
        int total = m.get("totalRegistros") instanceof Number
                ? ((Number) m.get("totalRegistros")).intValue() : 0;
        Long idPrimero = m.get("idPrimerRegistroAlterado") instanceof Number
                ? ((Number) m.get("idPrimerRegistroAlterado")).longValue() : null;

        Set<Long> idsComprometidos = new HashSet<>();
        if (m.get("idsComprometidos") instanceof List) {
            for (Object o : (List<?>) m.get("idsComprometidos")) {
                if (o instanceof Number) {
                    idsComprometidos.add(((Number) o).longValue());
                }
            }
        }

        return new ResultadoAuditoriaCliente(
                integra,
                total,
                idPrimero,
                texto(m.get("hashEsperado")),
                texto(m.get("hashEncontrado")),
                texto(m.get("mensajeDetalle")),
                idsComprometidos);
    }

    private static String extraerError(RespuestaServidor resp, String defaultMsg) {
        return (resp != null && resp.getMensaje() != null)
                ? "[" + resp.getCodigo() + "] " + resp.getMensaje()
                : defaultMsg;
    }

    private static String texto(Object v) {
        return v == null ? "" : String.valueOf(v);
    }
}

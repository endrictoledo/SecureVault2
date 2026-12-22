/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.seguridad;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import securevault.cliente2.modelo.OrdenResumenCliente;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.red.ClienteTransporteHibrido;
import securevault.cliente2.red.Constantes;

/**
 * Servicio del Cliente para firmar y enviar órdenes (CREAR_ORDEN) y
 * consultarlas (LISTAR_ORDENES) viajando siempre cifrado con
 * ClienteTransporteHibrido hacia localhost:8443 (Proxy).
 */
/**
 *
 * @author endri
 */
public final class ServicioOrdenesCliente {

    private final ClienteTransporteHibrido transporte;

    public ServicioOrdenesCliente(ClienteTransporteHibrido transporte) {
        this.transporte = transporte;
    }

    /**
     * 1) Normaliza el monto a 2 decimales exactos (igual que MontoOrden en el
     * Core). 2) Construye la cadena canónica:
     * monto|beneficiario|descripcion|documentoRespaldo. 3) Firma con la llave
     * privada local (.key) usando GestorLlavesLocal y limpia la memoria. 4)
     * Envía CREAR_ORDEN cifrado híbrido + token de sesión al Proxy (8443).
     */
    public RespuestaServidor crearOrdenFirmada(
            SesionCliente sesion,
            GestorLlavesLocal gestorLlaves,
            String montoTexto,
            String beneficiarioTexto,
            String descripcionTexto,
            String documentoRespaldo) throws IOException, GeneralSecurityException {

        // Validación básica en UI (el Core volverá a validar todo con Primitivas de Dominio)
        String montoCanonico = normalizarMonto(montoTexto);
        String beneficiario = limpiarTextoObligatorio(beneficiarioTexto, "El beneficiario es obligatorio.");
        String descripcion = limpiarTextoObligatorio(descripcionTexto, "La descripción es obligatoria.");
        String documento = limpiarTextoObligatorio(documentoRespaldo,
                "Debes adjuntar un documento o escribir una referencia de respaldo.");

        // Cadena canónica EXACTA acordada con ServicioOrdenesCore
        String cadenaCanonica = montoCanonico + "|" + beneficiario + "|" + descripcion + "|" + documento;

        // Firma efímera SHA256withRSA (los bytes de la llave privada se borran con Arrays.fill al terminar)
        String firmaDigital = gestorLlaves.firmarConLlaveActual(cadenaCanonica);

        Map<String, String> datos = new LinkedHashMap<>();
        datos.put("monto", montoCanonico);
        datos.put("beneficiario", beneficiario);
        datos.put("descripcion", descripcion);
        datos.put("documentoRespaldo", documento);

        char[] tokenChars = sesion.copiarTokenChars();
        try {
            return transporte.enviarCifrado(
                    Constantes.ACCION_CREAR_ORDEN, tokenChars, datos, firmaDigital);
        } finally {
            // Siempre limpiamos la copia del token de la RAM
            Arrays.fill(tokenChars, '\0');
        }
    }

    /**
     * Solicita LISTAR_ORDENES al Core (devuelve las órdenes propias si es
     * OPERADOR, o las pendientes si es AUTORIZADOR).
     */
    public List<OrdenResumenCliente> listarOrdenes(SesionCliente sesion)
            throws IOException, GeneralSecurityException {

        char[] tokenChars = sesion.copiarTokenChars();
        RespuestaServidor resp;
        try {
            resp = transporte.enviarCifrado(Constantes.ACCION_LISTAR_ORDENES, tokenChars, null, null);
        } finally {
            Arrays.fill(tokenChars, '\0');
        }

        if (resp == null || !resp.isExito()) {
            String msg = (resp != null && resp.getMensaje() != null)
                    ? "[" + resp.getCodigo() + "] " + resp.getMensaje()
                    : "No se pudieron obtener las órdenes.";
            throw new IOException(msg);
        }

        List<OrdenResumenCliente> resultado = new ArrayList<>();
        if (resp.getDatos() instanceof List) {
            List<?> filas = (List<?>) resp.getDatos();
            for (Object item : filas) {
                if (item instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> m = (Map<String, Object>) item;
                    long idOrden = m.get("idOrden") instanceof Number
                            ? ((Number) m.get("idOrden")).longValue()
                            : 0L;
                    boolean firmaValida = Boolean.TRUE.equals(m.get("firmaSolicitanteValida"));
                    resultado.add(new OrdenResumenCliente(
                            idOrden,
                            textoSeguro(m.get("monto")),
                            textoSeguro(m.get("beneficiario")),
                            textoSeguro(m.get("descripcion")),
                            textoSeguro(m.get("documentoRespaldo")),
                            textoSeguro(m.get("usernameSolicitante")),
                            textoSeguro(m.get("firmaSolicitante")),
                            textoSeguro(m.get("estado")),
                            textoSeguro(m.get("fechaCreacion")),
                            firmaValida
                    ));
                }
            }
        }
        return resultado;
    }

    // Normaliza "15000" -> "15000.00" para que la firma coincida 100% con MontoOrden.textoCanonico()
    private static String normalizarMonto(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("El monto es obligatorio.");
        }
        try {
            BigDecimal bd = new BigDecimal(raw.trim());
            if (bd.compareTo(BigDecimal.ZERO) <= 0 || bd.scale() > 2) {
                throw new IllegalArgumentException(
                        "El monto debe ser mayor a 0 y tener máximo 2 decimales (ej. 15000.00).");
            }
            return bd.setScale(2, RoundingMode.UNNECESSARY).toPlainString();
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Formato de monto inválido (usa solo números y punto decimal).");
        }
    }

    private static String limpiarTextoObligatorio(String raw, String mensajeError) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException(mensajeError);
        }
        return raw.trim();
    }

    private static String textoSeguro(Object valor) {
        return valor == null ? "" : String.valueOf(valor);
    }

    /**
     * Firma el dictamen del Autorizador con SHA256withRSA sobre: idOrden + "|"
     * + estadoDecision + "|" + firmaSolicitante donde estadoDecision es
     * "AUTORIZADA" o "RECHAZADA", envía el PIN MFA y limpia la memoria.
     */
    public RespuestaServidor resolverOrdenFirmada(
            SesionCliente sesion,
            GestorLlavesLocal gestorLlaves,
            OrdenResumenCliente orden,
            String estadoDecision,
            SecretoSeguro secretoPin) throws IOException, GeneralSecurityException {

        // 1. Cadena canónica exacta acordada con ServicioOrdenesServidor
        String cadenaResolucion = orden.getIdOrden() + "|"
                + estadoDecision + "|"
                + orden.getFirmaSolicitante();

        // 2. Firma digital del Autorizador (los bytes del .key se borran con Arrays.fill)
        String firmaAutorizador = gestorLlaves.firmarConLlaveActual(cadenaResolucion);

        String accion = "AUTORIZADA".equals(estadoDecision)
                ? Constantes.ACCION_AUTORIZAR_ORDEN
                : Constantes.ACCION_RECHAZAR_ORDEN;

        char[] pinChars = secretoPin.consumirChars();
        char[] tokenChars = sesion.copiarTokenChars();
        Map<String, String> datos = new LinkedHashMap<>();
        try {
            datos.put("idOrden", String.valueOf(orden.getIdOrden()));
            datos.put("pinMfa", new String(pinChars));
            return transporte.enviarCifrado(accion, tokenChars, datos, firmaAutorizador);
        } finally {
            // Borramos el PIN y la copia del token de la RAM siempre
            SecretoSeguro.limpiarArreglo(pinChars);
            Arrays.fill(tokenChars, '\0');
            datos.clear();
        }
    }
}

package securevault.server2;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.server2.dao.ConexionBD;
import securevault.server2.dao.OrdenDAO;
import securevault.server2.dao.UsuarioDAO;
import securevault.server2.dominio.NombreUsuario;
import securevault.server2.modelo.RespuestaServidor;
import securevault.server2.modelo.Usuario;
import securevault.server2.seguridad.CryptoRSAUtil;
import securevault.server2.seguridad.DatosToken;
import securevault.server2.seguridad.FirmaDigitalUtil;
import securevault.server2.seguridad.ServicioOrdenesServidor;

/**
 * Prueba local del Día 5 (Órdenes, Cifrado en Reposo, No Repudio y Segregación
 * de Funciones).
 */
public final class TestOrdenesDia5 {

    public static void main(String[] args) throws Exception {
        System.out.println("=== PRUEBAS DEL DIA 5 (ORDENES, CIFRADO EN REPOSO Y NO REPUDIO) ===\n");

        // Cargamos la llave privada local de operador1 (generada en el Día 2)
        String privOpB64 = new String(
                Files.readAllBytes(Paths.get("llaves_locales/operador1_privada.key")),
                StandardCharsets.UTF_8).trim();
        PrivateKey privOperador = CryptoRSAUtil.base64ALlavePrivada(privOpB64);

        try (ConexionBD conexionBD = new ConexionBD()) {
            UsuarioDAO usuarioDAO = new UsuarioDAO(conexionBD);
            OrdenDAO ordenDAO = new OrdenDAO(conexionBD);
            ServicioOrdenesServidor servicio = new ServicioOrdenesServidor(ordenDAO, usuarioDAO);

            Usuario op = usuarioDAO.buscarPorUsername(NombreUsuario.of("operador1"));
            Usuario aut = usuarioDAO.buscarPorUsername(NombreUsuario.of("autorizador1"));

            DatosToken tokenOperador = new DatosToken(
                    op.getIdUsuario(), "operador1", "OPERADOR", "jti-op", System.currentTimeMillis() + 60000);
            DatosToken tokenAutorizador = new DatosToken(
                    aut.getIdUsuario(), "autorizador1", "AUTORIZADOR", "jti-aut", System.currentTimeMillis() + 60000);

            // 1) CREAR ORDEN VÁLIDA FIRMADA POR OPERADOR1
            String monto = "15000.00";
            String beneficiario = "Proveedor Prueba SA";
            String descripcion = "Pago factura 505 prueba Dia 5";
            String documento = "REF-FACTURA-505";
            String cadenaCanonica = monto + "|" + beneficiario + "|" + descripcion + "|" + documento;
            String firmaValida = FirmaDigitalUtil.firmar(
                    cadenaCanonica.getBytes(StandardCharsets.UTF_8), privOperador);

            Map<String, String> datosOrden = new LinkedHashMap<>();
            datosOrden.put("monto", monto);
            datosOrden.put("beneficiario", beneficiario);
            datosOrden.put("descripcion", descripcion);
            datosOrden.put("documentoRespaldo", documento);

            RespuestaServidor respCrear = servicio.crearOrden(tokenOperador, datosOrden, firmaValida);
            verificar(respCrear.isExito(), "Debió crear la orden válida: " + respCrear.getMensaje());
            @SuppressWarnings("unchecked")
            long idOrden = ((Number) ((Map<String, Object>) respCrear.getDatos()).get("idOrden")).longValue();
            System.out.println("[OK] 1) Orden #" + idOrden + " creada y firmada con SHA256withRSA.");

            // 2) COMPROBAR CIFRADO EN REPOSO DIRECTO EN MYSQL (debe verse ilegible)
            try (Connection conn = conexionBD.obtenerConexion(); PreparedStatement ps = conn.prepareStatement(
                    "SELECT monto_cifrado, beneficiario_cifrado FROM ordenes WHERE id_orden = ?")) {
                ps.setLong(1, idOrden);
                try (ResultSet rs = ps.executeQuery()) {
                    verificar(rs.next(), "La orden debe existir en MySQL.");
                    String montoCrudo = rs.getString("monto_cifrado");
                    String benefCrudo = rs.getString("beneficiario_cifrado");
                    verificar(!montoCrudo.contains("15000") && montoCrudo.contains(":"),
                            "El monto en MySQL debe estar cifrado con formato iv:cifrado.");
                    verificar(!benefCrudo.contains("Proveedor"),
                            "El beneficiario en MySQL debe estar cifrado.");
                    System.out.println("[OK] 2) Cifrado en reposo comprobado en MySQL: monto_cifrado="
                            + montoCrudo.substring(0, 26) + "...");
                }
            }

            // 3) PRUEBA DE NO REPUDIO: alterar 1 carácter del monto con la misma firma -> RECHAZADO
            Map<String, String> datosAlterados = new LinkedHashMap<>(datosOrden);
            datosAlterados.put("monto", "15001.00");
            RespuestaServidor respAlterada = servicio.crearOrden(tokenOperador, datosAlterados, firmaValida);
            verificar(!respAlterada.isExito() && "403_FIRMA_INVALIDA".equals(respAlterada.getCodigo()),
                    "Debió rechazar la orden alterada con 403_FIRMA_INVALIDA.");
            System.out.println("[OK] 3) Orden alterada en 1 carácter -> RECHAZADA (" + respAlterada.getCodigo() + ").");

            // 4) SEGREGACIÓN DE FUNCIONES: operador1 intenta aprobar su propia orden -> RECHAZADO
            Map<String, String> datosAuto = new LinkedHashMap<>();
            datosAuto.put("idOrden", String.valueOf(idOrden));
            datosAuto.put("pinMfa", "123456");
            RespuestaServidor respSoD = servicio.resolverOrden(
                    tokenOperador, datosAuto, firmaValida, ServicioOrdenesServidor.ESTADO_AUTORIZADA);
            verificar(!respSoD.isExito() && "403_SOD_VIOLATION".equals(respSoD.getCodigo()),
                    "Debió bloquear la auto-aprobación con 403_SOD_VIOLATION.");
            System.out.println("[OK] 4) Intento de auto-aprobación -> BLOQUEADO (" + respSoD.getCodigo() + ").");

            // 5) PIN MFA INCORRECTO: autorizador1 intenta aprobar con PIN falso -> RECHAZADO
            Map<String, String> datosPinMalo = new LinkedHashMap<>();
            datosPinMalo.put("idOrden", String.valueOf(idOrden));
            datosPinMalo.put("pinMfa", "000000");
            RespuestaServidor respPinMalo = servicio.resolverOrden(
                    tokenAutorizador, datosPinMalo, firmaValida, ServicioOrdenesServidor.ESTADO_AUTORIZADA);
            verificar(!respPinMalo.isExito() && "401_MFA_INVALIDO".equals(respPinMalo.getCodigo()),
                    "Debió rechazar el PIN MFA incorrecto con 401_MFA_INVALIDO.");
            System.out.println("[OK] 5) PIN MFA incorrecto en autorización -> BLOQUEADO (" + respPinMalo.getCodigo() + ").");
        }

        System.out.println("\n=== [EXITO TOTAL] Bloque 5B (Core de Ordenes) verificado al 100% ===");
    }

    private static void verificar(boolean condicion, String error) {
        if (!condicion) {
            throw new AssertionError("[FALLO] " + error);
        }
    }
}

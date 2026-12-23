/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import securevault.server2.dao.OrdenDAO;
import securevault.server2.dao.UsuarioDAO;
import securevault.server2.dominio.DescripcionOrden;
import securevault.server2.dominio.MontoOrden;
import securevault.server2.dominio.NombreBeneficiario;
import securevault.server2.dominio.PinMfa;
import securevault.server2.dominio.RolSistema;
import securevault.server2.dominio.ValidacionDominioException;
import securevault.server2.modelo.OrdenFinanciera;
import securevault.server2.modelo.RespuestaServidor;
import securevault.server2.modelo.Usuario;
import securevault.server2.dao.BitacoraDAO;

/**
 *
 * @author endri
 */
public final class ServicioOrdenesServidor {

    // Coinciden EXACTAMENTE con el ENUM('PENDIENTE','AUTORIZADA','RECHAZADA') de tu tabla 'ordenes'
    public static final String ESTADO_PENDIENTE = "PENDIENTE";
    public static final String ESTADO_AUTORIZADA = "AUTORIZADA";
    public static final String ESTADO_RECHAZADA = "RECHAZADA";

    // Tope de tamaño para documentoRespaldo (ej. un archivo de 32 KB en Base64 ocupa ~44 KB)
    private static final int MAX_CHARS_DOCUMENTO = 100_000;

    private final OrdenDAO ordenDAO;
    private final UsuarioDAO usuarioDAO;
    private final BitacoraDAO bitacoraDAO;

    public ServicioOrdenesServidor(OrdenDAO ordenDAO, UsuarioDAO usuarioDAO) {
        this(ordenDAO, usuarioDAO, null);
    }

    public ServicioOrdenesServidor(OrdenDAO ordenDAO, UsuarioDAO usuarioDAO, BitacoraDAO bitacoraDAO) {
        this.ordenDAO = ordenDAO;
        this.usuarioDAO = usuarioDAO;
        this.bitacoraDAO = bitacoraDAO;
    }

    /**
     * Acción CREAR_ORDEN (solo rol OPERADOR): 1) Valida entradas con Primitivas
     * de Dominio inmutables. 2) Verifica firma SHA256withRSA del solicitante
     * usando su llave pública guardada en MySQL. 3) Guarda la orden con sus 4
     * campos sensibles CIFRADOS EN REPOSO.
     */
    public RespuestaServidor crearOrden(DatosToken datosToken, Map<String, String> datos, String firmaDigital) {

        if (datos == null || esVacio(firmaDigital)) {
            return RespuestaServidor.error("400_BAD_REQUEST",
                    "Faltan los datos de la orden o la firma digital del solicitante.");
        }

        // 1. Validar TODAS las entradas con Primitivas de Dominio inmutables
        MontoOrden monto;
        NombreBeneficiario beneficiario;
        DescripcionOrden descripcion;
        String documento;
        try {
            monto = MontoOrden.of(datos.get("monto"));
            beneficiario = NombreBeneficiario.of(datos.get("beneficiario"));
            descripcion = DescripcionOrden.of(datos.get("descripcion"));
            documento = validarDocumentoRespaldo(datos.get("documentoRespaldo"));
        } catch (ValidacionDominioException ex) {
            return RespuestaServidor.error("400_BAD_REQUEST", ex.getMessage());
        }

        try {
            // 2. Buscar al solicitante usando el idUsuario del TOKEN (NUNCA del payload del cliente)
            Usuario solicitante = usuarioDAO.buscarPorId(datosToken.getIdUsuario());
            if (solicitante == null || !solicitante.isActivo()) {
                return RespuestaServidor.error("401_NO_AUTORIZADO", "Solicitante no válido.");
            }

            // 3. Reconstruir la cadena canónica EXACTA: monto|beneficiario|descripcion|documentoRespaldo
            String cadenaCanonica = monto.textoCanonico() + "|"
                    + beneficiario.getValor() + "|"
                    + descripcion.getValor() + "|"
                    + documento;

            // 4. Verificar Firma Digital SHA256withRSA (Integridad y No Repudio)
            PublicKey llavePublicaSolicitante
                    = CryptoRSAUtil.base64ALlavePublica(solicitante.getLlavePublicaRsa());
            boolean firmaValida = FirmaDigitalUtil.verificar(
                    cadenaCanonica.getBytes(StandardCharsets.UTF_8),
                    firmaDigital,
                    llavePublicaSolicitante);

            if (!firmaValida) {
                System.err.println("[Core][ALERTA] Firma digital INVÁLIDA en CREAR_ORDEN de "
                        + datosToken.getUsername());
                registrarBitacora(datosToken.getUsername(), "FIRMA_INVALIDA",
                        "Firma digital inválida rechazada en CREAR_ORDEN");
                return RespuestaServidor.error("403_FIRMA_INVALIDA",
                        "Firma digital del solicitante inválida (fallo de integridad / No Repudio).");
            }

            // 5. Persistir la orden en MySQL (OrdenDAO cifra monto, beneficiario, descripción y documento)
            long idOrden = ordenDAO.insertarOrden(
                    monto.textoCanonico(),
                    beneficiario.getValor(),
                    descripcion.getValor(),
                    documento,
                    solicitante.getIdUsuario(),
                    firmaDigital.trim());
            registrarBitacora(datosToken.getUsername(), "CREAR_ORDEN",
                    "Orden #" + idOrden + " registrada y cifrada en reposo (monto $" + monto.textoCanonico() + ")");

            Map<String, Object> resultado = new LinkedHashMap<>();
            resultado.put("idOrden", idOrden);
            resultado.put("estado", ESTADO_PENDIENTE);
            resultado.put("monto", monto.textoCanonico());

            System.out.println("[Core][ORDEN] Orden #" + idOrden + " creada, verificada y cifrada en reposo por "
                    + datosToken.getUsername());
            return RespuestaServidor.ok("Orden registrada, firmada y cifrada correctamente.", resultado);

        } catch (SQLException ex) {
            System.err.println("[Core][ERROR] Error SQL al crear orden: " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_BD", "No se pudo registrar la orden.");
        } catch (GeneralSecurityException ex) {
            System.err.println("[Core][ERROR] Error criptográfico al crear orden: " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_CRIPTO", "Error criptográfico al procesar la orden.");
        }
    }

    /**
     * Acción LISTAR_ORDENES (OPERADOR ve sus propias órdenes; AUTORIZADOR ve
     * todas las PENDIENTES).
     */
    public RespuestaServidor listarOrdenes(DatosToken datosToken) {
        try {
            List<OrdenFinanciera> ordenes;
            if (RolSistema.OPERADOR.equals(datosToken.getRol())) {
                ordenes = ordenDAO.listarOrdenesPorSolicitante(datosToken.getIdUsuario());
            } else if (RolSistema.AUTORIZADOR.equals(datosToken.getRol())) {
                ordenes = ordenDAO.listarOrdenesPendientes();
                for (OrdenFinanciera o : ordenes) {
                    boolean valida = verificarFirmaSolicitanteOrden(o);
                    o.setFirmaSolicitanteValida(valida);
                }
            } else {
                return RespuestaServidor.error("403_ACCESO_DENEGADO",
                        "Su rol no tiene permiso para listar órdenes.");
            }
            return RespuestaServidor.ok("Órdenes obtenidas correctamente.", ordenes);
        } catch (SQLException | GeneralSecurityException ex) {
            System.err.println("[Core][ERROR] Error al listar órdenes: " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_BD", "No se pudieron consultar las órdenes.");
        }
    }

    /**
     * Acciones AUTORIZAR_ORDEN y RECHAZAR_ORDEN (solo rol AUTORIZADOR): Aplica
     * 5 candados de seguridad antes de actualizar la orden en MySQL: 1) Orden
     * existente y todavía PENDIENTE. 2) Segregación de Funciones: idAutorizador
     * != idSolicitante. 3) Revalidación de firma_solicitante contra la llave
     * pública del Operador. 4) Verificación del PIN MFA del Autorizador (PBKDF2
     * contra pin_mfa_hash). 5) Verificación de la firma digital SHA256withRSA
     * del Autorizador (No Repudio).
     */
    public RespuestaServidor resolverOrden(DatosToken datosToken, Map<String, String> datos,
            String firmaAutorizador, String estadoDecision) {

        if (!ESTADO_AUTORIZADA.equals(estadoDecision) && !ESTADO_RECHAZADA.equals(estadoDecision)) {
            return RespuestaServidor.error("400_BAD_REQUEST", "Estado de resolución inválido.");
        }
        if (datos == null || esVacio(datos.get("idOrden")) || esVacio(firmaAutorizador)) {
            return RespuestaServidor.error("400_BAD_REQUEST",
                    "Faltan idOrden, pinMfa o la firma digital del autorizador.");
        }

        long idOrden;
        PinMfa pinMfa;
        try {
            idOrden = Long.parseLong(datos.get("idOrden").trim());
            pinMfa = PinMfa.of(datos.get("pinMfa"));
        } catch (NumberFormatException | ValidacionDominioException ex) {
            return RespuestaServidor.error("400_BAD_REQUEST",
                    "idOrden o PIN MFA con formato inválido.");
        }

        char[] pinChars = pinMfa.aChars();
        try {
            // CANDADO 1: Verificar que la orden exista y siga en estado PENDIENTE
            OrdenFinanciera orden = ordenDAO.obtenerOrdenPorId(idOrden);
            if (orden == null) {
                return RespuestaServidor.error("404_ORDEN_NO_ENCONTRADA", "La orden no existe.");
            }
            if (!ESTADO_PENDIENTE.equals(orden.getEstado())) {
                return RespuestaServidor.error("409_ORDEN_YA_RESUELTA",
                        "Solo se pueden resolver órdenes en estado PENDIENTE.");
            }

            // CANDADO 2: SEGREGACIÓN DE FUNCIONES OBLIGATORIA (SoD)
            // Impide tajantemente que un usuario apruebe o rechace su propia solicitud
            if (orden.getIdSolicitante() == datosToken.getIdUsuario()) {
                System.err.println("[Core][ALERTA][SoD] Intento de auto-aprobación bloqueado para usuario #"
                        + datosToken.getIdUsuario() + " en orden #" + idOrden);
                registrarBitacora(datosToken.getUsername(), "SOD_VIOLATION",
                        "Intento de auto-resolución bloqueado en orden #" + idOrden);
                return RespuestaServidor.error("403_SOD_VIOLATION",
                        "Segregación de Funciones: no puede autorizar ni rechazar su propia orden.");
            }

            // CANDADO 3: REVALIDAR FIRMA DEL SOLICITANTE (confirma integridad de la orden en BD)
            Usuario solicitante = usuarioDAO.buscarPorId(orden.getIdSolicitante());
            if (solicitante == null) {
                return RespuestaServidor.error("500_ERROR_BD", "Solicitante de la orden no encontrado.");
            }
            PublicKey pubSolicitante = CryptoRSAUtil.base64ALlavePublica(solicitante.getLlavePublicaRsa());
            boolean firmaSolicitanteValida = FirmaDigitalUtil.verificar(
                    orden.obtenerCadenaCanonicaCreacion().getBytes(StandardCharsets.UTF_8),
                    orden.getFirmaSolicitante(),
                    pubSolicitante);
            if (!firmaSolicitanteValida) {
                System.err.println("[Core][ALERTA] ¡La firma del solicitante en la orden #"
                        + idOrden + " NO coincide con los datos!");
                return RespuestaServidor.error("403_FIRMA_SOLICITANTE_INVALIDA",
                        "La integridad de la orden original está comprometida.");
            }

            // CANDADO 4: VERIFICACIÓN MFA DE TRANSACCIÓN (PIN contra pin_mfa_hash del Autorizador)
            Usuario autorizador = usuarioDAO.buscarPorId(datosToken.getIdUsuario());
            if (autorizador == null || !autorizador.isActivo()) {
                return RespuestaServidor.error("401_NO_AUTORIZADO", "Autorizador no válido.");
            }
            boolean pinValido = HashUtil.verificarPBKDF2(
                    pinChars, autorizador.getPinMfaHash(), autorizador.getPinMfaSalt());
            if (!pinValido) {
                System.err.println("[Core][ALERTA] PIN MFA incorrecto al resolver orden #" + idOrden);
                registrarBitacora(datosToken.getUsername(), "MFA_FALLIDO",
                        "PIN MFA incorrecto al intentar resolver orden #" + idOrden);
                return RespuestaServidor.error("401_MFA_INVALIDO",
                        "PIN MFA incorrecto para confirmar la operación.");
            }

            // CANDADO 5: FIRMA DIGITAL DEL AUTORIZADOR (NO REPUDIO)
            // Cadena canónica de resolución: idOrden|AUTORIZADA|firmaSolicitante (o RECHAZADA)
            String cadenaResolucion = orden.getIdOrden() + "|"
                    + estadoDecision + "|"
                    + orden.getFirmaSolicitante();

            PublicKey pubAutorizador = CryptoRSAUtil.base64ALlavePublica(autorizador.getLlavePublicaRsa());
            boolean firmaAutorizadorValida = FirmaDigitalUtil.verificar(
                    cadenaResolucion.getBytes(StandardCharsets.UTF_8),
                    firmaAutorizador,
                    pubAutorizador);
            if (!firmaAutorizadorValida) {
                System.err.println("[Core][ALERTA] Firma digital del Autorizador INVÁLIDA en orden #" + idOrden);
                registrarBitacora(datosToken.getUsername(), "FIRMA_INVALIDA",
                        "Firma digital del autorizador inválida en orden #" + idOrden);
                return RespuestaServidor.error("403_FIRMA_INVALIDA",
                        "Firma digital del autorizador inválida (fallo de No Repudio).");
            }

            // ¡PASÓ LOS 5 CANDADOS! Actualizamos la orden en MySQL
            boolean actualizada = ordenDAO.actualizarResolucionOrden(
                    orden.getIdOrden(), estadoDecision, autorizador.getIdUsuario(), firmaAutorizador.trim());
            if (!actualizada) {

                return RespuestaServidor.error("409_ORDEN_YA_RESUELTA",
                        "La orden ya había sido resuelta anteriormente.");
            }

            Map<String, Object> resultado = new LinkedHashMap<>();
            resultado.put("idOrden", orden.getIdOrden());
            resultado.put("estado", estadoDecision);

            System.out.println("[Core][ORDEN] Orden #" + idOrden + " marcada como " + estadoDecision
                    + " por " + datosToken.getUsername() + " (MFA + Firma RSA verificados).");
            String accionLog = ESTADO_AUTORIZADA.equals(estadoDecision) ? "AUTORIZAR_ORDEN" : "RECHAZAR_ORDEN";
            registrarBitacora(datosToken.getUsername(), accionLog,
                    "Orden #" + idOrden + " resuelta como " + estadoDecision + " con MFA y firma RSA");
            return RespuestaServidor.ok("Orden " + estadoDecision + " correctamente.", resultado);

        } catch (SQLException ex) {
            System.err.println("[Core][ERROR] Error SQL al resolver orden: " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_BD", "No se pudo actualizar la orden.");
        } catch (GeneralSecurityException ex) {
            System.err.println("[Core][ERROR] Error criptográfico al resolver orden: " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_CRIPTO", "Error criptográfico al verificar firmas.");
        } finally {
            // Borramos el PIN MFA de la RAM inmediatamente
            Arrays.fill(pinChars, '\0');
        }
    }

    private static String validarDocumentoRespaldo(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new ValidacionDominioException("El documento o referencia de respaldo es obligatorio.");
        }
        String limpio = raw.trim();
        if (limpio.length() > MAX_CHARS_DOCUMENTO) {
            throw new ValidacionDominioException(
                    "El documento de respaldo excede el límite máximo permitido.");
        }
        if (limpio.contains("\n") || limpio.contains("\r")) {
            throw new ValidacionDominioException(
                    "El documento de respaldo no puede contener saltos de línea.");
        }
        return limpio;
    }

    private static boolean esVacio(String texto) {
        return texto == null || texto.trim().isEmpty();
    }

    private void registrarBitacora(String usuario, String accion, String detalle) {
        if (bitacoraDAO != null) {
            bitacoraDAO.registrarEvento(usuario, accion, detalle);
        }
    }

    private boolean verificarFirmaSolicitanteOrden(OrdenFinanciera orden) {
        try {
            Usuario solicitante = usuarioDAO.buscarPorId(orden.getIdSolicitante());
            if (solicitante == null) {
                return false;
            }
            PublicKey pub = CryptoRSAUtil.base64ALlavePublica(solicitante.getLlavePublicaRsa());
            return FirmaDigitalUtil.verificar(
                    orden.obtenerCadenaCanonicaCreacion().getBytes(StandardCharsets.UTF_8),
                    orden.getFirmaSolicitante(),
                    pub);
        } catch (SQLException | GeneralSecurityException | IllegalArgumentException ex) {
            return false;
        }
    }
}

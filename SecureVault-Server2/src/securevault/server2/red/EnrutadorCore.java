package securevault.server2.red;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Base64;
import java.util.Map;
import javax.crypto.SecretKey;
import securevault.server2.modelo.PayloadInterno;
import securevault.server2.modelo.RespuestaServidor;
import securevault.server2.modelo.TramaCliente;
import securevault.server2.seguridad.AlmacenLlavesCore;
import securevault.server2.seguridad.CryptoAESUtil;
import securevault.server2.seguridad.DatosToken;
import securevault.server2.seguridad.PoliticaRBAC;
import securevault.server2.seguridad.ServicioAutenticacionCore;
import securevault.server2.seguridad.ServicioOrdenesServidor;
import securevault.server2.seguridad.ServicioBitacoraCore;

/**
 * Enrutador central de acciones del Core tras superar la validación M2M.
 * Descifra la TramaCliente híbrida (RSA + AES-128/IV), valida Tokens, RBAC y
 * despacha Auth/MFA/Logout.
 */
public final class EnrutadorCore {

    private static final Gson GSON = new Gson();

    private final AlmacenLlavesCore almacenLlaves;
    private final ServicioAutenticacionCore servicioAuth;
    private final ServicioOrdenesServidor servicioOrdenes;
    private final ServicioBitacoraCore servicioBitacora;

    public EnrutadorCore(AlmacenLlavesCore almacenLlaves, ServicioAutenticacionCore servicioAuth, ServicioOrdenesServidor servicioOrdenes) {
        this(almacenLlaves, servicioAuth, servicioOrdenes, null);
    }

    public EnrutadorCore(AlmacenLlavesCore almacenLlaves, ServicioAutenticacionCore servicioAuth, ServicioOrdenesServidor servicioOrdenes, ServicioBitacoraCore servicioBitacora) {
        this.almacenLlaves = almacenLlaves;
        this.servicioAuth = servicioAuth;
        this.servicioOrdenes = servicioOrdenes;
        this.servicioBitacora = servicioBitacora;
    }

    public RespuestaServidor procesarTramaCliente(String tramaJsonCliente) {
        if (tramaJsonCliente == null || tramaJsonCliente.trim().isEmpty()) {
            return RespuestaServidor.error("400_TRAMA_VACIA", "La trama del cliente está vacía.");
        }

        JsonObject jsonObj;
        try {
            JsonElement elem = JsonParser.parseString(tramaJsonCliente);
            if (!elem.isJsonObject()) {
                return RespuestaServidor.error("400_TRAMA_INVALIDA", "La trama debe ser un objeto JSON.");
            }
            jsonObj = elem.getAsJsonObject();
        } catch (JsonSyntaxException ex) {
            return RespuestaServidor.error("400_JSON_INVALIDO", "JSON de trama cliente inválido.");
        }

        // Única petición previa a obtener la llave pública del Core: GET_PUBLIC_KEY
        if (!jsonObj.has("claveAesCifradaRSA") && !jsonObj.has("payloadCifradoAES")) {
            String accion = jsonObj.has("accion") ? jsonObj.get("accion").getAsString() : null;
            if (Constantes.ACCION_GET_PUBLIC_KEY.equals(accion)) {
                return responderPublicKey();
            }
            return RespuestaServidor.error(
                    "400_CIFRADO_REQUERIDO",
                    "Todas las operaciones distintas a GET_PUBLIC_KEY requieren cifrado híbrido.");
        }

        PayloadInterno payload;
        try {
            TramaCliente trama = GSON.fromJson(jsonObj, TramaCliente.class);
            payload = descifrarTramaCliente(trama);
        } catch (IllegalArgumentException | GeneralSecurityException | JsonSyntaxException ex) {
            System.err.println("[Core] Error descifrando TramaCliente híbrida: " + ex.getMessage());
            return RespuestaServidor.error(
                    "400_TRAMA_CIFRADA_INVALIDA",
                    "No fue posible descifrar la trama híbrida del cliente.");
        }

        return despacharPayload(payload);
    }

    private RespuestaServidor responderPublicKey() {
        return RespuestaServidor.ok(
                "Llave pública RSA del Servidor Central",
                almacenLlaves.getLlavePublicaBase64());
    }

    private PayloadInterno descifrarTramaCliente(TramaCliente trama) throws GeneralSecurityException {
        if (trama == null
                || esVacio(trama.getClaveAesCifradaRSA())
                || esVacio(trama.getIv())
                || esVacio(trama.getPayloadCifradoAES())) {
            throw new IllegalArgumentException("Campos de cifrado híbrido incompletos.");
        }

        byte[] claveAesCifrada = Base64.getDecoder().decode(trama.getClaveAesCifradaRSA().trim());
        byte[] iv = Base64.getDecoder().decode(trama.getIv().trim());
        SecretKey claveAes = almacenLlaves.descifrarClaveAes(claveAesCifrada);

        String payloadJson = CryptoAESUtil.descifrarAES(trama.getPayloadCifradoAES(), claveAes, iv);
        PayloadInterno payload = GSON.fromJson(payloadJson, PayloadInterno.class);
        if (payload == null || esVacio(payload.getAccion())) {
            throw new IllegalArgumentException("Payload interno sin acción.");
        }
        return payload;
    }

    private RespuestaServidor despacharPayload(PayloadInterno payload) {
        String accion = payload.getAccion().trim();
        if (!PoliticaRBAC.esAccionConocida(accion)) {
            return RespuestaServidor.error("400_ACCION_INVALIDA", "Acción no reconocida: " + accion);
        }

        try {
            if (Constantes.ACCION_GET_PUBLIC_KEY.equals(accion)) {
                return responderPublicKey();
            }

            if (Constantes.ACCION_LOGIN.equals(accion)) {
                Map<String, String> datos = payload.getDatos();
                String username = datos != null ? datos.get("username") : null;
                String pass = datos != null ? datos.get("password") : null;
                char[] passChars = pass != null ? pass.toCharArray() : new char[0];
                Map<String, Object> resp = servicioAuth.login(username, passChars);
                return RespuestaServidor.ok("Credenciales válidas. Complete el desafío MFA.", resp);
            }

            if (Constantes.ACCION_VERIFY_MFA.equals(accion)) {
                Map<String, String> datos = payload.getDatos();
                String challengeId = datos != null ? datos.get("challengeId") : null;
                String pinMfa = datos != null ? datos.get("pinMfa") : null;
                char[] pinChars = pinMfa != null ? pinMfa.toCharArray() : new char[0];
                Map<String, Object> resp = servicioAuth.verificarMfa(challengeId, pinChars);
                return RespuestaServidor.ok("Autenticación MFA exitosa.", resp);
            }

            DatosToken datosToken = servicioAuth.autenticarYAutorizar(accion, payload.getToken());

            if (Constantes.ACCION_LOGOUT.equals(accion)) {
                servicioAuth.logout(datosToken);
                return RespuestaServidor.ok("Sesión cerrada y token revocado.", null);
            }

            if (servicioOrdenes != null) {
                if (Constantes.ACCION_CREAR_ORDEN.equals(accion)) {
                    return servicioOrdenes.crearOrden(datosToken, payload.getDatos(), payload.getFirmaDigital());
                }
                if (Constantes.ACCION_LISTAR_ORDENES.equals(accion)) {
                    return servicioOrdenes.listarOrdenes(datosToken);
                }
                if (Constantes.ACCION_AUTORIZAR_ORDEN.equals(accion)) {
                    return servicioOrdenes.resolverOrden(
                            datosToken, payload.getDatos(), payload.getFirmaDigital(),
                            ServicioOrdenesServidor.ESTADO_AUTORIZADA);
                }
                if (Constantes.ACCION_RECHAZAR_ORDEN.equals(accion)) {
                    return servicioOrdenes.resolverOrden(
                            datosToken, payload.getDatos(), payload.getFirmaDigital(),
                            ServicioOrdenesServidor.ESTADO_RECHAZADA);
                }
            }
            if (servicioBitacora != null) {
                if (Constantes.ACCION_CONSULTAR_BITACORA.equals(accion)) {
                    return servicioBitacora.consultarBitacora(datosToken);
                }
                if (Constantes.ACCION_AUDITAR_BITACORA.equals(accion)) {
                    return servicioBitacora.auditarBitacora(datosToken);
                }
            }

            return RespuestaServidor.error(
                    "501_ACCION_PENDIENTE",
                    "Token y rol '" + datosToken.getRol() + "' autorizados para " + accion
                    + " (pendiente Día 5/6).");

        } catch (ServicioAutenticacionCore.ExcepcionAutenticacion ex) {
            return RespuestaServidor.error(ex.getCodigo(), ex.getMessage());
        } catch (SQLException ex) {
            System.err.println("[Core] Error de BD en acción " + accion + ": " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_BD", "Error interno al consultar la base de datos.");
        } catch (GeneralSecurityException ex) {
            System.err.println("[Core] Error criptográfico en acción " + accion + ": " + ex.getMessage());
            return RespuestaServidor.error("500_ERROR_CRIPTO", "Error criptográfico en el servidor.");
        }
    }

    private static boolean esVacio(String s) {
        return s == null || s.trim().isEmpty();
    }
}

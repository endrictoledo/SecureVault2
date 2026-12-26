package securevault.server2.red;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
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
import securevault.server2.seguridad.ServicioBitacoraCore;
import securevault.server2.seguridad.ServicioOrdenesServidor;

/**
 * Enrutador central de acciones del Servidor Central (Core) una vez superada la aduana M2M.
 *
 * Responsabilidades clave:
 * 1) Descifra la TramaCliente híbrida (RSA-2048 + AES-128-CBC/IV) enviada por el Cliente.
 * 2) Valida tokens firmados con HMAC-SHA256, revocaciones en MySQL y permisos RBAC por rol.
 * 3) Despacha la operación (Auth/MFA/Logout, Órdenes con No Repudio, o Bitácora Forense).
 * 4) Cifra la RespuestaServidor de VUELTA con la misma clave AES efímera de la petición
 *    y un IV aleatorio nuevo, garantizando CERO texto plano en tránsito (Anti-Sniffing).
 */
public final class EnrutadorCore {

    private static final Gson GSON = new Gson();

    private final AlmacenLlavesCore almacenLlaves;
    private final ServicioAutenticacionCore servicioAuth;
    private final ServicioOrdenesServidor servicioOrdenes;
    private final ServicioBitacoraCore servicioBitacora;

    /**
     * Constructor compacto para pruebas unitarias de autenticación/RBAC (Día 4).
     */
    public EnrutadorCore(AlmacenLlavesCore almacenLlaves, ServicioAutenticacionCore servicioAuth) {
        this(almacenLlaves, servicioAuth, null, null);
    }

    /**
     * Constructor intermedio para pruebas de autenticación + órdenes (Día 5).
     */
    public EnrutadorCore(
            AlmacenLlavesCore almacenLlaves,
            ServicioAutenticacionCore servicioAuth,
            ServicioOrdenesServidor servicioOrdenes) {
        this(almacenLlaves, servicioAuth, servicioOrdenes, null);
    }

    /**
     * Constructor completo utilizado por CoreServer en producción (Auth + Órdenes + Bitácora).
     */
    public EnrutadorCore(
            AlmacenLlavesCore almacenLlaves,
            ServicioAutenticacionCore servicioAuth,
            ServicioOrdenesServidor servicioOrdenes,
            ServicioBitacoraCore servicioBitacora) {
        this.almacenLlaves = almacenLlaves;
        this.servicioAuth = servicioAuth;
        this.servicioOrdenes = servicioOrdenes;
        this.servicioBitacora = servicioBitacora;
    }

    /**
     * Procesa una trama JSON del Cliente y devuelve la línea JSON lista para enviar por el Socket.
     *
     * Si la petición llegó cifrada híbrida (todas menos GET_PUBLIC_KEY), cifra también la
     * RespuestaServidor de regreso usando la MISMA clave AES efímera de la petición y un IV nuevo.
     * Así, ni Wireshark ni el Proxy pueden ver el Token de sesión, los montos ni la bitácora.
     */
    public String procesarYSerializar(String tramaJsonCliente) {
        if (tramaJsonCliente == null || tramaJsonCliente.trim().isEmpty()) {
            return GSON.toJson(RespuestaServidor.error("400_TRAMA_VACIA", "La trama del cliente está vacía."));
        }

        JsonObject jsonObj;
        try {
            JsonElement elem = JsonParser.parseString(tramaJsonCliente);
            if (!elem.isJsonObject()) {
                return GSON.toJson(RespuestaServidor.error("400_TRAMA_INVALIDA", "La trama debe ser un objeto JSON."));
            }
            jsonObj = elem.getAsJsonObject();
        } catch (JsonSyntaxException ex) {
            return GSON.toJson(RespuestaServidor.error("400_JSON_INVALIDO", "JSON de trama cliente inválido."));
        }

        // Única petición permitida sin cifrado previo: GET_PUBLIC_KEY (la llave pública se puede compartir)
        if (!jsonObj.has("claveAesCifradaRSA") && !jsonObj.has("payloadCifradoAES")) {
            String accion = extraerAccionTexto(jsonObj);
            if (Constantes.ACCION_GET_PUBLIC_KEY.equals(accion)) {
                return GSON.toJson(responderPublicKey());
            }
            return GSON.toJson(RespuestaServidor.error(
                    "400_CIFRADO_REQUERIDO",
                    "Todas las operaciones distintas a GET_PUBLIC_KEY requieren cifrado híbrido."));
        }

        // 1. Desciframos la petición y conservamos temporalmente la clave AES efímera para cifrar la vuelta
        TramaDescifrada descifrada;
        try {
            TramaCliente trama = GSON.fromJson(jsonObj, TramaCliente.class);
            descifrada = descifrarTramaYRetenerClave(trama);
        } catch (IllegalArgumentException | GeneralSecurityException | JsonSyntaxException ex) {
            System.err.println("[Core] Error descifrando TramaCliente híbrida: " + ex.getMessage());
            return GSON.toJson(RespuestaServidor.error(
                    "400_TRAMA_CIFRADA_INVALIDA",
                    "No fue posible descifrar la trama híbrida del cliente."));
        }

        // 2. Ejecutamos la lógica de negocio (Login, MFA, Crear Orden, Autorizar, Auditar, etc.)
        RespuestaServidor respuesta = despacharPayload(descifrada.payload);

        // 3. Ciframos la RespuestaServidor de regreso con AES-128 + un IV aleatorio NUEVO (Anti-Sniffing)
        byte[] ivRespuesta = CryptoAESUtil.generarIV();
        try {
            String respuestaPlanaJson = GSON.toJson(respuesta);
            String respuestaCifradaB64 = CryptoAESUtil.cifrarAES(
                    respuestaPlanaJson, descifrada.claveAesEfimera, ivRespuesta);

            // Devolvemos una TramaCliente de vuelta (no hace falta reenviar claveAesCifradaRSA
            // porque el Cliente fue quien creó esta clave AES y ya la tiene en su memoria)
            TramaCliente tramaRespuesta = new TramaCliente(
                    null,
                    Base64.getEncoder().encodeToString(ivRespuesta),
                    respuestaCifradaB64);
            return GSON.toJson(tramaRespuesta);
        } catch (GeneralSecurityException ex) {
            System.err.println("[Core] Error cifrando la respuesta de regreso: " + ex.getMessage());
            return GSON.toJson(RespuestaServidor.error(
                    "500_ERROR_CRIPTO", "Error interno al cifrar la respuesta."));
        } finally {
            // Higiene de memoria: borramos el IV de respuesta de la RAM
            Arrays.fill(ivRespuesta, (byte) 0);
        }
    }

    /**
     * Versión que devuelve el objeto RespuestaServidor directamente en memoria (útil para
     * pruebas unitarias en consola como TestCoreDia4 donde no se prueba la red).
     */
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
            String accion = extraerAccionTexto(jsonObj);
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
            payload = descifrarTramaYRetenerClave(trama).payload;
        } catch (IllegalArgumentException | GeneralSecurityException | JsonSyntaxException ex) {
            System.err.println("[Core] Error descifrando TramaCliente híbrida: " + ex.getMessage());
            return RespuestaServidor.error(
                    "400_TRAMA_CIFRADA_INVALIDA",
                    "No fue posible descifrar la trama híbrida del cliente.");
        }

        return despacharPayload(payload);
    }

    /**
     * Construye la respuesta con la llave pública RSA-2048 del Servidor Central en Base64.
     */
    private RespuestaServidor responderPublicKey() {
        return RespuestaServidor.ok(
                "Llave pública RSA del Servidor Central",
                almacenLlaves.getLlavePublicaBase64());
    }

    /**
     * Abre el sobre híbrido del Cliente:
     * 1) Usa la llave PRIVADA RSA del Core para recuperar la clave AES-128 desechable.
     * 2) Usa esa clave AES-128 + el IV recibido para descifrar el PayloadInterno.
     * 3) Limpia los bytes crudos del IV de petición y devuelve tanto el PayloadInterno como
     *    la clave AES (para poder cifrar la respuesta de regreso al mismo Cliente).
     */
    private TramaDescifrada descifrarTramaYRetenerClave(TramaCliente trama) throws GeneralSecurityException {
        if (trama == null
                || esVacio(trama.getClaveAesCifradaRSA())
                || esVacio(trama.getIv())
                || esVacio(trama.getPayloadCifradoAES())) {
            throw new IllegalArgumentException("Campos de cifrado híbrido incompletos.");
        }

        byte[] claveAesCifrada = Base64.getDecoder().decode(trama.getClaveAesCifradaRSA().trim());
        byte[] iv = Base64.getDecoder().decode(trama.getIv().trim());
        try {
            SecretKey claveAes = almacenLlaves.descifrarClaveAes(claveAesCifrada);

            String payloadJson = CryptoAESUtil.descifrarAES(trama.getPayloadCifradoAES(), claveAes, iv);
            PayloadInterno payload = GSON.fromJson(payloadJson, PayloadInterno.class);
            if (payload == null || esVacio(payload.getAccion())) {
                throw new IllegalArgumentException("Payload interno sin acción.");
            }
            return new TramaDescifrada(payload, claveAes);
        } finally {
            Arrays.fill(iv, (byte) 0);
        }
    }

    /**
     * Enruta la acción descifrada aplicando el principio de Menor Privilegio (RBAC).
     * - Acciones públicas de acceso: GET_PUBLIC_KEY, LOGIN y VERIFY_MFA.
     * - Todas las demás acciones exigen pasar primero por autenticarYAutorizar(accion, token),
     *   que verifica firma HMAC del token, expiración, revocación en MySQL y permiso del rol.
     */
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
                try {
                    Map<String, Object> resp = servicioAuth.login(username, passChars);
                    return RespuestaServidor.ok("Credenciales válidas. Complete el desafío MFA.", resp);
                } finally {
                    // Limpiamos los caracteres de la contraseña de la RAM inmediatamente
                    Arrays.fill(passChars, '\0');
                }
            }

            if (Constantes.ACCION_VERIFY_MFA.equals(accion)) {
                Map<String, String> datos = payload.getDatos();
                String challengeId = datos != null ? datos.get("challengeId") : null;
                String pinMfa = datos != null ? datos.get("pinMfa") : null;
                char[] pinChars = pinMfa != null ? pinMfa.toCharArray() : new char[0];
                try {
                    Map<String, Object> resp = servicioAuth.verificarMfa(challengeId, pinChars);
                    return RespuestaServidor.ok("Autenticación MFA exitosa.", resp);
                } finally {
                    // Limpiamos los caracteres del PIN MFA de la RAM inmediatamente
                    Arrays.fill(pinChars, '\0');
                }
            }

            // Aduana central de Token + Revocación en MySQL + Control de Roles (RBAC)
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
                    "Token y rol '" + datosToken.getRol() + "' autorizados para " + accion + ".");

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

    private static String extraerAccionTexto(JsonObject jsonObj) {
        if (jsonObj == null || !jsonObj.has("accion")) {
            return null;
        }
        JsonElement accionElem = jsonObj.get("accion");
        if (accionElem == null || accionElem.isJsonNull()
                || !accionElem.isJsonPrimitive() || !accionElem.getAsJsonPrimitive().isString()) {
            return null;
        }
        return accionElem.getAsString();
    }

    private static boolean esVacio(String s) {
        return s == null || s.trim().isEmpty();
    }

    /**
     * Contenedor interno inmutable para devolver tanto el Payload descifrado
     * como la clave AES efímera que se usará para cifrar la respuesta de regreso.
     */
    private static final class TramaDescifrada {
        final PayloadInterno payload;
        final SecretKey claveAesEfimera;

        TramaDescifrada(PayloadInterno payload, SecretKey claveAesEfimera) {
            this.payload = payload;
            this.claveAesEfimera = claveAesEfimera;
        }
    }
}

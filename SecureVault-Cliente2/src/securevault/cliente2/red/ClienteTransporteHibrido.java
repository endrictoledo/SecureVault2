package securevault.cliente2.red;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import javax.crypto.SecretKey;
import securevault.cliente2.modelo.PayloadInterno;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.modelo.TramaCliente;
import securevault.cliente2.seguridad.CryptoAESUtil;
import securevault.cliente2.seguridad.CryptoRSAUtil;
import securevault.cliente2.seguridad.SecretoSeguro;

/**
 * Capa de red TCP del Cliente con cifrado híbrido bidireccional (RSA-2048 + AES-128-CBC/IV)
 * hacia el Reverse Proxy (puerto 8443).
 *
 * REGLA DE ARQUITECTURA:
 * El Cliente SOLO conoce al Proxy (127.0.0.1:8443). Jamás se conecta directo al Core (9090)
 * ni a MySQL (3306). Además, tanto la petición de ida como la respuesta de regreso viajan
 * cifradas de extremo a extremo para pasar la prueba Anti-Sniffing (Wireshark).
 */
public final class ClienteTransporteHibrido {

    private static final Gson GSON = new Gson();
    private static final int TIMEOUT_CONEXION_MS = 5000;

    private final String hostProxy;
    private final int puertoProxy;
    // Llave pública RSA del Core guardada en caché tras el primer saludo GET_PUBLIC_KEY
    private volatile PublicKey llavePublicaCore;

    /**
     * Crea el transporte apuntando al Proxy local por defecto (127.0.0.1:8443).
     */
    public ClienteTransporteHibrido() {
        this(Constantes.HOST_LOCAL, Constantes.PUERTO_PROXY);
    }

    /**
     * Crea el transporte apuntando a un host y puerto específico del Proxy (útil en pruebas).
     */
    public ClienteTransporteHibrido(String hostProxy, int puertoProxy) {
        this.hostProxy = hostProxy;
        this.puertoProxy = puertoProxy;
    }

    /**
     * Solicita al Servidor Central (pasando por el Proxy) su llave pública RSA-2048.
     * Esta es la ÚNICA petición que viaja sin cifrar, porque una llave pública está diseñada
     * para compartirse y sirve como el "candado abierto" con el que cifraremos la clave AES.
     */
    public synchronized PublicKey obtenerLlavePublicaCore() throws IOException, GeneralSecurityException {
        if (llavePublicaCore != null) {
            return llavePublicaCore;
        }
        String peticion = "{\"accion\":\"" + Constantes.ACCION_GET_PUBLIC_KEY + "\"}";
        String lineaRespuesta = intercambiarLineaCruda(peticion);
        RespuestaServidor resp = GSON.fromJson(lineaRespuesta, RespuestaServidor.class);

        if (resp == null || !resp.isExito() || resp.getDatos() == null) {
            String msg = resp != null ? resp.getMensaje() : "Sin respuesta del Proxy/Core.";
            throw new IOException("No fue posible obtener la llave pública del Core: " + msg);
        }

        String llaveB64 = null;
        if (resp.getDatos() instanceof String) {
            llaveB64 = (String) resp.getDatos();
        } else if (resp.getDatos() instanceof Map) {
            Object llaveObj = ((Map<?, ?>) resp.getDatos()).get("llavePublicaRsa");
            if (llaveObj instanceof String) {
                llaveB64 = (String) llaveObj;
            }
        }
        if (llaveB64 == null || llaveB64.trim().isEmpty()) {
            throw new IOException("El Core devolvió una llave pública RSA vacía.");
        }
        this.llavePublicaCore = CryptoRSAUtil.base64ALlavePublica(llaveB64);
        return this.llavePublicaCore;
    }

    /**
     * Envía una acción protegida con cifrado híbrido de IDA y descifra la respuesta de VUELTA:
     * 1) Genera una llave AES-128 desechable (solo dura esta petición) y un IV aleatorio de 16 bytes.
     * 2) Cifra el PayloadInterno (acción, token, datos, firmaDigital) con AES-128-CBC.
     * 3) Cifra esa llave AES desechable con la llave pública RSA del Core.
     * 4) Envía la TramaCliente al Proxy y recibe la respuesta cifrada del Core.
     * 5) Si la respuesta viene cifrada con AES (iv + payloadCifradoAES), la descifra con la MISMA
     *    llave AES desechable. Si es un error perimetral del Proxy (ej. 429 Rate Limit), lo lee directo.
     * 6) Limpia en memoria (Arrays.fill con ceros) las llaves y IVs en el bloque finally.
     */
    public RespuestaServidor enviarCifrado(
            String accion,
            char[] tokenChars,
            Map<String, String> datos,
            String firmaDigital) throws IOException, GeneralSecurityException {
        PublicKey publicaCore = obtenerLlavePublicaCore();

        String token = (tokenChars != null && tokenChars.length > 0) ? new String(tokenChars) : "";
        PayloadInterno payload = new PayloadInterno(accion, token, datos, firmaDigital);
        String payloadJson = GSON.toJson(payload);

        // Llave simétrica AES-128 desechable (solo vive durante esta única petición/respuesta)
        SecretKey claveAes = CryptoAESUtil.generarClaveAES();
        byte[] claveAesBytes = claveAes.getEncoded();
        byte[] ivPeticion = CryptoAESUtil.generarIV();

        try {
            // Cifrado de IDA (Cliente -> Core)
            String payloadCifrado = CryptoAESUtil.cifrarAES(payloadJson, claveAes, ivPeticion);
            byte[] claveAesCifrada = CryptoRSAUtil.cifrarRSA(claveAesBytes, publicaCore);

            TramaCliente trama = new TramaCliente(
                    Base64.getEncoder().encodeToString(claveAesCifrada),
                    Base64.getEncoder().encodeToString(ivPeticion),
                    payloadCifrado);

            String lineaRespuesta = intercambiarLineaCruda(GSON.toJson(trama));

            // Descifrado de VUELTA (Core -> Cliente)
            return interpretarRespuesta(lineaRespuesta, claveAes);
        } finally {
            // Higiene de memoria: sobrescribimos los bytes de la clave AES y el IV con ceros
            SecretoSeguro.limpiarArreglo(claveAesBytes);
            Arrays.fill(ivPeticion, (byte) 0);
        }
    }

    /**
     * Interpreta la línea JSON recibida desde el Proxy:
     * - Si contiene los campos 'iv' y 'payloadCifradoAES', significa que el Core cifró la
     *   RespuestaServidor con nuestra clave AES efímera (protección Anti-Sniffing). La desciframos.
     * - Si no los trae (por ejemplo, cuando el Proxy responde 429_RATE_LIMIT o 503 antes de llegar
     *   al Core), la leemos directamente como una RespuestaServidor de error.
     */
    private RespuestaServidor interpretarRespuesta(String lineaRespuesta, SecretKey claveAes)
            throws GeneralSecurityException, IOException {
        JsonElement elemento = JsonParser.parseString(lineaRespuesta);
        if (!elemento.isJsonObject()) {
            throw new IOException("El servidor devolvió un JSON inesperado.");
        }
        JsonObject obj = elemento.getAsJsonObject();

        // Caso normal seguro: el Core devolvió la respuesta cifrada con nuestra clave AES efímera
        if (obj.has("iv") && obj.has("payloadCifradoAES")
                && !obj.get("iv").isJsonNull() && !obj.get("payloadCifradoAES").isJsonNull()) {
            TramaCliente tramaResp = GSON.fromJson(obj, TramaCliente.class);
            byte[] ivRespuesta = Base64.getDecoder().decode(tramaResp.getIv().trim());
            try {
                String respuestaPlanaJson = CryptoAESUtil.descifrarAES(
                        tramaResp.getPayloadCifradoAES(), claveAes, ivRespuesta);
                return GSON.fromJson(respuestaPlanaJson, RespuestaServidor.class);
            } finally {
                // Limpiamos también el IV de la respuesta en memoria
                Arrays.fill(ivRespuesta, (byte) 0);
            }
        }

        // Caso de error perimetral del Proxy (ej. 429 Rate Limit, 413 Trama Excedida, 503 Core apagado)
        return GSON.fromJson(obj, RespuestaServidor.class);
    }

    /**
     * Abre un Socket TCP de un solo uso hacia el Proxy (127.0.0.1:8443), manda una línea JSON
     * terminada en salto de línea (\n) y lee la línea JSON de respuesta.
     */
    private String intercambiarLineaCruda(String lineaJson) throws IOException {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(hostProxy, puertoProxy), TIMEOUT_CONEXION_MS);
            socket.setSoTimeout(Constantes.TIMEOUT_SOCKET_MS);
            socket.setTcpNoDelay(true);

            PrintWriter salida = new PrintWriter(
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);
            BufferedReader entrada = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));

            salida.println(lineaJson);
            salida.flush();

            String respuestaJson = entrada.readLine();
            if (respuestaJson == null || respuestaJson.trim().isEmpty()) {
                throw new IOException("El Proxy cerró la conexión sin responder.");
            }
            return respuestaJson;
        }
    }
}

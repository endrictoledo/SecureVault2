package securevault.cliente2.red;

import com.google.gson.Gson;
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
 * Capa de red TCP del Cliente con cifrado híbrido (RSA-2048 + AES-128-CBC/IV) hacia el Proxy.
 * Prohibida cualquier conexión directa al Core o a MySQL.
 */
public final class ClienteTransporteHibrido {

    private static final Gson GSON = new Gson();
    private static final int TIMEOUT_CONEXION_MS = 5000;

    private final String hostProxy;
    private final int puertoProxy;
    private volatile PublicKey llavePublicaCore;

    public ClienteTransporteHibrido() {
        this(Constantes.HOST_LOCAL, Constantes.PUERTO_PROXY);
    }

    public ClienteTransporteHibrido(String hostProxy, int puertoProxy) {
        this.hostProxy = hostProxy;
        this.puertoProxy = puertoProxy;
    }

    public synchronized PublicKey obtenerLlavePublicaCore() throws IOException, GeneralSecurityException {
        if (llavePublicaCore != null) {
            return llavePublicaCore;
        }
        String peticion = "{\"accion\":\"" + Constantes.ACCION_GET_PUBLIC_KEY + "\"}";
        RespuestaServidor resp = intercambiarJson(peticion);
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

    public RespuestaServidor enviarCifrado(
            String accion,
            char[] tokenChars,
            Map<String, String> datos,
            String firmaDigital) throws IOException, GeneralSecurityException {
        PublicKey publicaCore = obtenerLlavePublicaCore();

        String token = (tokenChars != null && tokenChars.length > 0) ? new String(tokenChars) : "";
        PayloadInterno payload = new PayloadInterno(accion, token, datos, firmaDigital);
        String payloadJson = GSON.toJson(payload);

        SecretKey claveAes = CryptoAESUtil.generarClaveAES();
        byte[] claveAesBytes = claveAes.getEncoded();
        byte[] iv = CryptoAESUtil.generarIV();

        try {
            String payloadCifrado = CryptoAESUtil.cifrarAES(payloadJson, claveAes, iv);
            byte[] claveAesCifrada = CryptoRSAUtil.cifrarRSA(claveAesBytes, publicaCore);

            TramaCliente trama = new TramaCliente(
                    Base64.getEncoder().encodeToString(claveAesCifrada),
                    Base64.getEncoder().encodeToString(iv),
                    payloadCifrado);
            return intercambiarJson(GSON.toJson(trama));
        } finally {
            SecretoSeguro.limpiarArreglo(claveAesBytes);
            Arrays.fill(iv, (byte) 0);
        }
    }

    private RespuestaServidor intercambiarJson(String lineaJson) throws IOException {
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
            return GSON.fromJson(respuestaJson, RespuestaServidor.class);
        }
    }
}

/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.proxy2;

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
import java.util.Base64;
import securevault.proxy2.modelo.SobreM2M;

/**
 *
 * @author endri
 */
/**
 * Conector TCP interno del Proxy hacia SecureVault-Server2 (127.0.0.1:9090).
 * Lee SV_ACCESS_KEY_ID y SV_PSK_SECRET de Windows, envuelve la trama del
 * cliente en un SobreM2M y la firma con HmacSHA256 antes de enviarla al
 * Servidor Central.
 */
public class ConectorServer {

    private static final int TIMEOUT_CONEXION_MS = 5000;
    private static final Gson GSON = new Gson();

    private final String hostServer;
    private final int puertoServer;

    // Credenciales M2M leídas desde las variables de entorno de Windows (CERO secretos hardcodeados)
    private final String accessKeyId;
    private final String pskSecret;

    public ConectorServer() {
        this(Constantes.HOST_LOCAL, Constantes.PUERTO_SERVER);
    }

    public ConectorServer(String hostServer, int puertoServer) {
        this.hostServer = hostServer;
        this.puertoServer = puertoServer;

        // Leemos el "gafete" del Proxy y la contraseña compartida (PSK) desde Windows
        this.accessKeyId = System.getenv(Constantes.ENV_ACCESS_KEY_ID);
        this.pskSecret = System.getenv(Constantes.ENV_PSK_SECRET);

        // Si falta cualquiera de las dos variables, detenemos el arranque (fail-closed: nunca operar sin seguridad)
        if (this.accessKeyId == null || this.accessKeyId.trim().isEmpty()
                || this.pskSecret == null || this.pskSecret.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Faltan las variables de entorno " + Constantes.ENV_ACCESS_KEY_ID
                    + " o " + Constantes.ENV_PSK_SECRET + " para iniciar el Proxy.");
        }
    }

    /**
     * Toma la trama cifrada del Cliente (sin abrirla ni descifrarla), la mete
     * en un SobreM2M firmado con HmacSHA256 y la envía por Socket al Servidor
     * Central (9090).
     */
    public String reenviarAlServer(String tramaClienteJson) throws IOException, GeneralSecurityException {

        // 1. Convertimos la trama exacta del cliente a Base64 para que viaje como texto limpio dentro del sobre
        String mensajeOriginalB64 = Base64.getEncoder()
                .encodeToString(tramaClienteJson.getBytes(StandardCharsets.UTF_8));

        // 2. Tomamos la hora exacta en milisegundos (el Core la revisará para frenar ataques de repetición)
        long timestamp = System.currentTimeMillis();

        // 3. Armamos el SobreM2M todavía sin firma para obtener la cadena exacta: accessKeyId|timestamp|mensajeOriginal
        SobreM2M sobre = new SobreM2M(accessKeyId, timestamp, mensajeOriginalB64, null);
        String cadenaCanonica = sobre.obtenerCadenaCanonica();

        // 4. Calculamos la firma HmacSHA256 mezclando esa cadena con SV_PSK_SECRET
        String firmaHmac = HmacUtil.calcularHmac(cadenaCanonica, pskSecret);
        sobre.setFirmaHmacSHA256(firmaHmac);

        // 5. Convertimos el SobreM2M ya firmado a una línea JSON con Gson
        String sobreJson = GSON.toJson(sobre);

        // 6. Abrimos el Socket interno hacia 127.0.0.1:9090 y enviamos el sobre firmado
        try (Socket socketServer = new Socket()) {
            
            // Máximo 5 segundos para lograr conectarse al Core
            socketServer.connect(new InetSocketAddress(hostServer, puertoServer), TIMEOUT_CONEXION_MS);
            // Máximo 15 segundos esperando que el Core responda
            socketServer.setSoTimeout(Constantes.TIMEOUT_SOCKET_MS);

            PrintWriter salida = new PrintWriter(new OutputStreamWriter(socketServer.getOutputStream(), StandardCharsets.UTF_8), true);
            BufferedReader entrada = new BufferedReader(new InputStreamReader(socketServer.getInputStream(), StandardCharsets.UTF_8));

            // Enviamos el SobreM2M firmado terminado en '\n'
            salida.println(tramaClienteJson);
            salida.flush();

            // Leemos la respuesta del Core respetando también un límite máximo de bytes
            String respuesta = LectorTramaSeguro.leerLineaConLimite(socketServer.getInputStream(), Constantes.MAX_TRAMA_BYTES);
            if (respuesta == null) {
                throw new IOException("El Servidor Central cerró la conexión sin responder.");
            }
            return respuesta;
        }
    }
}

/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.red;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import securevault.server2.modelo.RespuestaServidor;
import securevault.server2.modelo.SobreM2M;
import securevault.server2.seguridad.HmacUtil;

/**
 * Hilo trabajador del Servidor Central (puerto 9090). Reutiliza la lógica de
 * M2mAuthenticator.java del proyecto original. Regla Zero Trust: RECHAZA
 * cualquier conexión que no traiga un SobreM2M con: 1) accessKeyId válido, 2)
 * timestamp reciente (ventana de ±30 segundos contra ataques Replay), y 3)
 * firma HmacSHA256 válida calculada con SV_PSK_SECRET.
 */
/**
 *
 * @author endri
 */
public class ManejadorProxyServer implements Runnable {

    // Tolerancia máxima de reloj: 30 segundos (30,000 ms). Si un atacante captura
    // un paquete válido hoy y lo reenvía 1 minuto después, el Core lo rechaza.
    private static final long VENTANA_REPLAY_MS = 30_000L;
    private static final Gson GSON = new Gson();

    private static final int MAX_M2M_BYTES = Constantes.MAX_TRAMA_BYTES * 2;

    private final Socket socketEntrante;
    private final String accessKeyEsperado;
    private final EnrutadorCore enrutadorCore;

    public ManejadorProxyServer(
            Socket socketEntrante,
            String accessKeyEsperado,
            EnrutadorCore enrutadorCore) {
        this.socketEntrante = socketEntrante;
        this.accessKeyEsperado = accessKeyEsperado;
        this.enrutadorCore = enrutadorCore;
    }

    @Override
    public void run() {
        String ipOrigen = socketEntrante.getInetAddress().getHostAddress();

        // try-with-resources cierra automáticamente el socket y el escritor al terminar
        try (Socket socket = this.socketEntrante; PrintWriter salida = new PrintWriter(
                new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true)) {

            // Timeout anti-Slowloris (máximo 15 segundos esperando datos)
            socket.setSoTimeout(Constantes.TIMEOUT_SOCKET_MS);

            // 1. Leemos la línea JSON con tope máximo de bytes (anti-DoS de memoria)
            String lineaM2M;
            try {
                lineaM2M = LectorTramaSeguro.leerLineaConLimite(
                        socket.getInputStream(), MAX_M2M_BYTES);
            } catch (LectorTramaSeguro.TramaExcedidaException ex) {
                System.err.println("[Core][ALERTA] Trama gigante rechazada desde " + ipOrigen);
                responder(salida, RespuestaServidor.error("413_TRAMA_MUY_GRANDE", "Trama excedida."));
                return;
            }

            if (lineaM2M == null || lineaM2M.trim().isEmpty()) {
                return;
            }

            // 2. Intentamos convertir el JSON recibido al objeto SobreM2M
            SobreM2M sobre;
            try {
                sobre = GSON.fromJson(lineaM2M, SobreM2M.class);
            } catch (JsonSyntaxException ex) {
                System.err.println("[Core][ALERTA] JSON malformado rechazado desde " + ipOrigen);
                responder(salida, RespuestaServidor.error("401_HMAC_INVALIDO", "Acceso denegado."));
                return;
            }

            // Si alguien se conectó directo al 9090 mandando otra cosa (sin campos de SobreM2M), lo cortamos
            if (sobre == null
                    || esVacio(sobre.getAccessKeyId())
                    || esVacio(sobre.getMensajeOriginal())
                    || esVacio(sobre.getFirmaHmacSHA256())) {
                System.err.println("[Core][ALERTA] Tráfico directo sin SobreM2M bloqueado desde " + ipOrigen);
                responder(salida, RespuestaServidor.error("401_HMAC_INVALIDO", "Firma M2M requerida."));
                return;
            }

            // 3. VALIDACIÓN M2M #1: ¿Coincide el "gafete" (accessKeyId) del Proxy?
            // Usamos MessageDigest.isEqual (tiempo constante) en lugar de .equals()
            boolean accessKeyValido = MessageDigest.isEqual(
                    accessKeyEsperado.getBytes(StandardCharsets.UTF_8),
                    sobre.getAccessKeyId().getBytes(StandardCharsets.UTF_8));
            if (!accessKeyValido) {
                System.err.println("[Core][ALERTA] AccessKeyId desconocido rechazado desde " + ipOrigen);
                responder(salida, RespuestaServidor.error("401_HMAC_INVALIDO", "Proxy no autorizado."));
                return;
            }

            // 4. VALIDACIÓN M2M #2: ¿El timestamp es reciente (±30 segundos)? (Anti-Replay)
            long diferenciaMs = Math.abs(System.currentTimeMillis() - sobre.getTimestamp());
            if (diferenciaMs > VENTANA_REPLAY_MS) {
                System.err.println("[Core][ALERTA] Posible ataque Replay (timestamp fuera de ventana).");
                responder(salida, RespuestaServidor.error("409_REPLAY_DETECTADO", "Petición expirada."));
                return;
            }

            // 5. VALIDACIÓN M2M #3: Comprobar la firma HmacSHA256 con SV_PSK_SECRET
            boolean hmacValido;
            try {
                hmacValido = HmacUtil.verificarHmac(sobre.getAccessKeyId(),sobre.getTimestamp(),
                        sobre.getMensajeOriginal(),sobre.getFirmaHmacSHA256());
            } catch (GeneralSecurityException ex) {
                System.err.println("[Core][ERROR] Fallo al verificar HMAC: " + ex.getMessage());
                responder(salida, RespuestaServidor.error("500_ERROR_INTERNO", "Error interno."));
                return;
            }

            if (!hmacValido) {
                System.err.println("[Core][ALERTA] Firma HMAC-SHA256 INVÁLIDA desde " + ipOrigen + " -> RECHAZADO.");
                responder(salida, RespuestaServidor.error("401_HMAC_INVALIDO", "Firma HMAC inválida."));
                return;
            }

            // 6. ¡PASÓ TODAS LAS ADUANAS M2M! Sacamos la trama del cliente que venía en Base64
            String tramaClienteJson;
            try {
                byte[] bytesCliente = Base64.getDecoder().decode(sobre.getMensajeOriginal());
                tramaClienteJson = new String(bytesCliente, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ex) {
                responder(salida, RespuestaServidor.error("400_BAD_REQUEST", "Trama Base64 inválida."));
                return;
            }

            System.out.println("[Core][OK] SobreM2M autenticado (" + sobre.getAccessKeyId()
                    + "). Trama recibida: " + tramaClienteJson.length() + " chars.");

            // 7. Enrutamiento con cifrado híbrido bidireccional (Ida y Vuelta):
            // Descifra la petición del Cliente, ejecuta la lógica (Auth/Órdenes/Bitácora)
            // y cifra la RespuestaServidor de regreso con la misma clave AES efímera + un IV nuevo.
            // Así, ni siquiera Wireshark ni el Proxy pueden ver tokens o montos de vuelta.
            String respuestaJson = enrutadorCore.procesarYSerializar(tramaClienteJson);
            salida.println(respuestaJson);
            salida.flush();

        } catch (IOException ex) {
            System.err.println("[Core] Conexión cerrada con " + ipOrigen + ": " + ex.getMessage());
        }
    }

    private void responder(PrintWriter salida, RespuestaServidor respuesta) {
        salida.println(GSON.toJson(respuesta));
        salida.flush();
    }

    private static boolean esVacio(String texto) {
        return texto == null || texto.trim().isEmpty();
    }
}

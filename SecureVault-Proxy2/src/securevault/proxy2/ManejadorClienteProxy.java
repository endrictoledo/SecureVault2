/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.proxy2;

import com.google.gson.Gson;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import securevault.proxy2.LectorTramaSeguro.TramaExcedidaException;
import securevault.proxy2.modelo.RespuestaServidor;

/**
 *
 * @author endri
 */
/**
 * Hilo trabajador del Proxy: aplica los controles de firewall antes de reenviar
 * al Core. Orden estricto: 1) Rate Limiting -> 2) Límite de tamaño de trama ->
 * 3) Firma M2M HMAC.
 */
public class ManejadorClienteProxy implements Runnable {

    private static final Gson GSON = new Gson();

    private final Socket socketCliente;
    private final ConectorServer conectorServer;
    private final LimitadorTasaIP limitador;

    public ManejadorClienteProxy(Socket socketCliente, ConectorServer conectorServer, LimitadorTasaIP limitador) {
        this.socketCliente = socketCliente;
        this.conectorServer = conectorServer;
        this.limitador = limitador;
    }

    @Override
    public void run() {
        // Obtenemos la dirección IP real desde donde se conectó este cliente
        String ipCliente = socketCliente.getInetAddress().getHostAddress();

        // try-with-resources asegura que el socket y la salida SIEMPRE se cierren al terminar
        try (Socket cliente = this.socketCliente; PrintWriter salida = new PrintWriter(
                new OutputStreamWriter(cliente.getOutputStream(), StandardCharsets.UTF_8), true)) {

            // Timeout de lectura (15 s): evita que un atacante deje conexiones colgadas (Slowloris)
            cliente.setSoTimeout(Constantes.TIMEOUT_SOCKET_MS);

            // --- ESCUDO 1: RATE LIMITING POR IP ---
            // Si esta IP ya superó el máximo de peticiones permitidas, la bloqueamos SIN leer 
            if (!limitador.permitir(ipCliente)) {
                System.err.println("[Proxy][BLOQUEO] Rate Limit excedido para IP: " + ipCliente);
                enviarError(salida, "429_RATE_LIMIT",
                        "Demasiadas peticiones desde su dirección IP. Intente más tarde.");
                return;
            }

            // --- ESCUDO 2: LÍMITE DE TAMAÑO DE TRAMA (BUFFER ANTI-DoS) ---
            String lineaJson;

            try {
                lineaJson = LectorTramaSeguro.leerLineaConLimite(
                        cliente.getInputStream(), Constantes.MAX_TRAMA_BYTES);
            } catch (TramaExcedidaException ex) {
                System.err.println("[Proxy][BLOQUEO] Trama gigante rechazada de " + ipCliente);
                enviarError(salida, "413_TRAMA_MUY_GRANDE",
                        "El mensaje excede el tamaño máximo permitido por el firewall.");
                return;
            }

            if (lineaJson == null || lineaJson.trim().isEmpty()) {
                return;
            }

            System.out.println("[Proxy] Trama recibida de " + ipCliente + " (" + lineaJson.length() + " chars) -> Firmando M2M y reenviando al Core...");

            // --- ESCUDO 3: REENVÍO CON FIRMA HMAC-SHA256 AL SERVIDOR CENTRAL ---
            String respuesta;

            try {
                respuesta = conectorServer.reenviarAlServer(lineaJson);
            } catch (IOException ex) {
                // Respuesta genérica segura (sin filtrar stack traces ni IPs internas)
                RespuestaServidor err = RespuestaServidor.error(
                        "503_CORE_NO_DISPONIBLE",
                        "Proxy activo; el Servidor Central aun no esta disponible.");
                respuesta = GSON.toJson(err);
            } catch (GeneralSecurityException ex) {
                System.err.println("[Proxy][ERROR] Fallo criptográfico al firmar M2M: " + ex.getMessage());
                RespuestaServidor err = RespuestaServidor.error(
                        "500_ERROR_INTERNO",
                        "Error interno de seguridad en el Proxy.");
                respuesta = GSON.toJson(err);
            }

            // Devolvemos la respuesta al Cliente JavaFX
            salida.println(respuesta);
            salida.flush();

        } catch (IOException ex) {
            System.err.println("[Proxy] Conexión cerrada con " + ipCliente + ": " + ex.getMessage());
        }
    }

    private void enviarError(PrintWriter salida, String codigo, String mensaje) {
        salida.println(GSON.toJson(RespuestaServidor.error(codigo, mensaje)));
        salida.flush();
    }
}

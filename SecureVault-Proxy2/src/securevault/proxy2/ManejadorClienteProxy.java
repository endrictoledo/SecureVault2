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
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import securevault.proxy2.modelo.RespuestaServidor;

/**
 *
 * @author endri
 */
public class ManejadorClienteProxy implements Runnable{

    private static final Gson GSON = new Gson();

    private final Socket socketCliente;
    private final ConectorServer conectorCore;

    public ManejadorClienteProxy(Socket socketCliente, ConectorServer conectorCore) {
        this.socketCliente = socketCliente;
        this.conectorCore = conectorCore;
    }

    @Override
    public void run() {
        String ipCliente = socketCliente.getInetAddress().getHostAddress();
        try (Socket cliente = this.socketCliente; BufferedReader entrada = new BufferedReader(
                new InputStreamReader(cliente.getInputStream(), StandardCharsets.UTF_8)); PrintWriter salida = new PrintWriter(
                new OutputStreamWriter(cliente.getOutputStream(), StandardCharsets.UTF_8), true)) {

            // Timeout de lectura anti-Slowloris (reutilizado de SecureVault original)
            cliente.setSoTimeout(Constantes.TIMEOUT_SOCKET_MS);

            String lineaJson = entrada.readLine();
            if (lineaJson == null || lineaJson.trim().isEmpty()) {
                return;
            }

            System.out.println("[Proxy] Trama recibida de " + ipCliente
                    + " (" + lineaJson.length() + " chars)");

            String respuesta;
            try {
                respuesta = conectorCore.reenviarAlCore(lineaJson);
            } catch (IOException ex) {
                // Respuesta genérica segura (sin filtrar stack traces ni IPs internas)
                RespuestaServidor err = RespuestaServidor.error(
                        "503_CORE_NO_DISPONIBLE",
                        "Proxy activo; el Servidor Central aun no esta disponible.");
                respuesta = GSON.toJson(err);
            }

            salida.println(respuesta);
            salida.flush();

        } catch (IOException ex) {
            System.err.println("[Proxy] Conexión cerrada con " + ipCliente + ": " + ex.getMessage());
        }
    }
}

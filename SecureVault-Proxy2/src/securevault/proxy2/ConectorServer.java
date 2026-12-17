/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.proxy2;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 *
 * @author endri
 */
public class ConectorServer {

    private static final int TIMEOUT_CONEXION_MS = 5000;

    private final String hostCore;
    private final int puertoCore;

    public ConectorServer() {
        this(Constantes.HOST_LOCAL, Constantes.PUERTO_SERVER);
    }

    public ConectorServer(String hostCore, int puertoCore) {
        this.hostCore = hostCore;
        this.puertoCore = puertoCore;
    }

    public String reenviarAlCore(String tramaJson) throws IOException {
        try (Socket socketCore = new Socket()) {
            socketCore.connect(new InetSocketAddress(hostCore, puertoCore), TIMEOUT_CONEXION_MS);
            socketCore.setSoTimeout(Constantes.TIMEOUT_SOCKET_MS);

            PrintWriter salida = new PrintWriter(
                    new OutputStreamWriter(socketCore.getOutputStream(), StandardCharsets.UTF_8), true);
            BufferedReader entrada = new BufferedReader(
                    new InputStreamReader(socketCore.getInputStream(), StandardCharsets.UTF_8));

            salida.println(tramaJson);
            salida.flush();

            String respuesta = entrada.readLine();
            if (respuesta == null) {
                throw new IOException("El Servidor Central cerró la conexión sin responder.");
            }
            return respuesta;
        }
    }
}

/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.proxy2;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Servidor Reverse Proxy / Firewall perimetral (puerto 8443).
 * Comparte un único LimitadorTasaIP entre todos los hilos para contar peticiones por IP.
 */
/**
 *
 * @author endri
 */
public class ProxyServer {

    private static final int TAMANO_POOL_HILOS = 20;
    // Regla del firewall: máximo 20 peticiones por IP cada 10 segundos (10,000 ms)
    private static final int RATE_LIMIT_MAX_PETICIONES = 20;
    private static final long RATE_LIMIT_VENTANA_MS = 10_000L;

    private final int puerto;
    private final ConectorServer conectorServer;
    private final LimitadorTasaIP limitador;
    private ExecutorService poolHilos;
    private ServerSocket serverSocket;
    private volatile boolean ejecutando;

    public ProxyServer(int puerto) {
        this.puerto = puerto;
        // Aquí se validan de inmediato SV_ACCESS_KEY_ID y SV_PSK_SECRET antes de abrir el puerto
        this.conectorServer = new ConectorServer();
        // Un solo limitador compartido por todo el Proxy para llevar el conteo real de cada IP
        this.limitador = new LimitadorTasaIP(RATE_LIMIT_MAX_PETICIONES, RATE_LIMIT_VENTANA_MS);
    }

    public void iniciar() throws IOException {
        this.poolHilos = Executors.newFixedThreadPool(TAMANO_POOL_HILOS);
        this.serverSocket = new ServerSocket(puerto);
        this.ejecutando = true;

        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                detener();
            }
        }, "proxy-shutdown"));

        System.out.println("[Proxy] Escuchando clientes en puerto " + puerto
                + " (pool=" + TAMANO_POOL_HILOS
                + ", RateLimit=" + RATE_LIMIT_MAX_PETICIONES + " req/" + (RATE_LIMIT_VENTANA_MS / 1000) + "s"
                + ", MaxTrama=" + (Constantes.MAX_TRAMA_BYTES / (1024 * 1024)) + "MB)...");

        while (ejecutando) {
            try {
                // Espera a que llegue una conexión de un Cliente JavaFX
                Socket socketCliente = serverSocket.accept();
                // Le entrega la conexión (junto con el conector M2M y el limitador) a uno de los 20 hilos
                poolHilos.execute(new ManejadorClienteProxy(socketCliente, conectorServer, limitador));
            } catch (IOException ex) {
                if (ejecutando) {
                    System.err.println("[Proxy] Error en accept(): " + ex.getMessage());
                }
            }
        }
    }

    public void detener() {
        ejecutando = false;
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException ignored) {
        }
        if (poolHilos != null) {
            poolHilos.shutdownNow();
        }
    }

    public static void main(String[] args) throws IOException {
        new ProxyServer(Constantes.PUERTO_PROXY).iniciar();
    }
}
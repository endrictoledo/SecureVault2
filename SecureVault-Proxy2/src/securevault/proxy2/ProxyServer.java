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
 *
 * @author endri
 */
public class ProxyServer {

    private static final int TAMANO_POOL_HILOS = 20;

    private final int puerto;
    private final ConectorServer conectorCore;
    private ExecutorService poolHilos;
    private ServerSocket serverSocket;
    private volatile boolean ejecutando;

    public ProxyServer(int puerto) {
        this.puerto = puerto;
        this.conectorCore = new ConectorServer();
    }

    public void iniciar() throws IOException {
        this.poolHilos = Executors.newFixedThreadPool(TAMANO_POOL_HILOS);
        this.serverSocket = new ServerSocket(puerto);
        this.ejecutando = true;

        // Apagado limpio al detener el proceso (reutilizado de SecureVaultProxy.java)
        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                detener();
            }
        }, "proxy-shutdown"));

        System.out.println("[Proxy] Escuchando clientes en puerto " + puerto
                + " (pool de " + TAMANO_POOL_HILOS + " hilos)...");

        while (ejecutando) {
            try {
                Socket socketCliente = serverSocket.accept();
                poolHilos.execute(new ManejadorClienteProxy(socketCliente, conectorCore));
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

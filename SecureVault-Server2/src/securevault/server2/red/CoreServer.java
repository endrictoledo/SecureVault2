/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.red;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import securevault.server2.dao.ConexionBD;

/**
 * Punto de entrada del Servidor Central (SecureVault-Server2). Escucha
 * EXCLUSIVAMENTE en 127.0.0.1:9090 (solo red interna local, invisible desde
 * afuera), valida la conexión JDBC al arrancar y exige firma HMAC válida del
 * Proxy en cada socket.
 */
/**
 *
 * @author endri
 */
public class CoreServer {

    private static final int TAMANO_POOL_HILOS = 20;
    private static final int BACKLOG_CONEXIONES = 50;
    private static final String RUTA_LLAVE_PUBLICA = "llaves_locales/core_publica.key";
    private static final String RUTA_LLAVE_PRIVADA = "llaves_locales/core_privada.key";

    private final String hostBind;
    private final int puerto;
    private final String accessKeyEsperado;
    private final String llavePublicaCoreB64;
    private final ConexionBD conexionBD;

    private ExecutorService poolHilos;
    private ServerSocket serverSocket;
    private volatile boolean ejecutando;

    public CoreServer() throws IOException, SQLException {
        this.hostBind = Constantes.HOST_LOCAL;
        this.puerto = Constantes.PUERTO_SERVER;

        // 1. Verificar que existan las variables de entorno M2M antes de abrir el puerto
        this.accessKeyEsperado = System.getenv(Constantes.ENV_ACCESS_KEY_ID);
        String psk = System.getenv(Constantes.ENV_PSK_SECRET);
        if (accessKeyEsperado == null || accessKeyEsperado.trim().isEmpty()
                || psk == null || psk.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Faltan " + Constantes.ENV_ACCESS_KEY_ID + " o " + Constantes.ENV_PSK_SECRET);
        }

        // 2. Cargar llave pública RSA del Core (generada en el Día 2) y confirmar que la privada existe
        Path rutaPub = Paths.get(RUTA_LLAVE_PUBLICA);
        Path rutaPriv = Paths.get(RUTA_LLAVE_PRIVADA);
        if (!Files.exists(rutaPub) || !Files.exists(rutaPriv)) {
            throw new IllegalStateException(
                    "No se encontraron las llaves del Core en 'llaves_locales/'. Ejecuta GeneradorLlavesSetup.");
        }
        this.llavePublicaCoreB64 = new String(Files.readAllBytes(rutaPub), StandardCharsets.UTF_8).trim();
        System.out.println("[Core] Llaves RSA del Servidor Central verificadas.");

        // 3. Verificar conexión JDBC con el usuario de menor privilegio (securevault2_db)
        this.conexionBD = new ConexionBD();
        try (Connection conn = conexionBD.obtenerConexion()) {
            if (!conn.isValid(3)) {
                throw new SQLException("No se pudo validar la conexión JDBC con MySQL.");
            }
        }
        System.out.println("[Core] Conexión JDBC a securevault2_db verificada (usuario de menor privilegio).");
    }

    public void iniciar() throws IOException {
        this.poolHilos = Executors.newFixedThreadPool(TAMANO_POOL_HILOS);

        // IMPORTANTE DE SEGURIDAD:
        // Al pasar InetAddress.getByName("127.0.0.1"), el socket SOLO escucha en tu máquina local.
        // Ninguna otra computadora de la red WiFi/LAN puede conectarse directo al puerto 9090.
        InetAddress direccionLocal = InetAddress.getByName(hostBind);
        this.serverSocket = new ServerSocket(puerto, BACKLOG_CONEXIONES, direccionLocal);
        this.ejecutando = true;

        // Apagado limpio: cierra socket, hilos y borra la contraseña de MySQL de la RAM
        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                detener();
            }
        }, "core-shutdown"));

        System.out.println("[Core] Escuchando internamente en " + hostBind + ":" + puerto
                + " (validación M2M HMAC obligatoria)...");

        while (ejecutando) {
            try {
                Socket socketEntrante = serverSocket.accept();
                poolHilos.execute(new ManejadorProxyServer(
                        socketEntrante, accessKeyEsperado, llavePublicaCoreB64));
            } catch (IOException ex) {
                if (ejecutando) {
                    System.err.println("[Core] Error en accept(): " + ex.getMessage());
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
        conexionBD.close();
    }

    public static void main(String[] args) throws Exception {
        new CoreServer().iniciar();
    }
}

package securevault.server2;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import securevault.server2.dao.ConexionBD;
import securevault.server2.dao.TokenRevocadoDAO;
import securevault.server2.dao.UsuarioDAO;
import securevault.server2.red.Constantes;
import securevault.server2.red.EnrutadorCore;
import securevault.server2.red.ManejadorProxyServer;
import securevault.server2.seguridad.AlmacenDesafiosMFA;
import securevault.server2.seguridad.AlmacenLlavesCore;
import securevault.server2.seguridad.ControlIntentosLogin;
import securevault.server2.seguridad.ServicioAutenticacionCore;
import securevault.server2.dao.OrdenDAO;
import securevault.server2.seguridad.ServicioOrdenesServidor;
import securevault.server2.dao.BitacoraDAO;
import securevault.server2.seguridad.ServicioBitacoraCore;

/**
 * Punto de entrada del Servidor Central (SecureVault-Server2). Escucha
 * EXCLUSIVAMENTE en 127.0.0.1:9090, exige firma HMAC válida del Proxy y enruta
 * acciones cifradas híbridas (RSA + AES-128/IV) con Auth, MFA, Tokens y RBAC.
 */
public class CoreServer {

    private static final int TAMANO_POOL_HILOS = 20;
    private static final int BACKLOG_CONEXIONES = 50;

    private final String hostBind;
    private final int puerto;
    private final String accessKeyEsperado;
    private final ConexionBD conexionBD;
    private final EnrutadorCore enrutadorCore;

    private ExecutorService poolHilos;
    private ServerSocket serverSocket;
    private volatile boolean ejecutando;

    public CoreServer() throws IOException, SQLException, GeneralSecurityException {
        this.hostBind = Constantes.HOST_LOCAL;
        this.puerto = Constantes.PUERTO_SERVER;

        // 1. Verificar variables de entorno obligatorias antes de abrir el puerto
        this.accessKeyEsperado = leerEnvRequerida(Constantes.ENV_ACCESS_KEY_ID);
        leerEnvRequerida(Constantes.ENV_PSK_SECRET);
        leerEnvRequerida(Constantes.ENV_TOKEN_SECRET);
        leerEnvRequerida(Constantes.ENV_AES_STORAGE_KEY);

        // 2. Cargar par de llaves RSA-2048 del Core desde llaves_locales/
        AlmacenLlavesCore almacenLlaves = AlmacenLlavesCore.cargarDesdeDisco();
        System.out.println("[Core] Llaves RSA del Servidor Central cargadas correctamente.");

        // 3. Verificar conexión JDBC con el usuario de menor privilegio (securevault2_db)
        this.conexionBD = new ConexionBD();
        try (Connection conn = conexionBD.obtenerConexion()) {
            if (!conn.isValid(3)) {
                throw new SQLException("No se pudo validar la conexión JDBC con MySQL.");
            }
        }
        System.out.println("[Core] Conexión JDBC a securevault2_db verificada (usuario de menor privilegio).");

        // 4. Inicializar servicio de autenticación, MFA, tokens revocados y RBAC
        UsuarioDAO usuarioDAO = new UsuarioDAO(conexionBD);
        TokenRevocadoDAO tokenRevocadoDAO = new TokenRevocadoDAO(conexionBD);
        OrdenDAO ordenDAO = new OrdenDAO(conexionBD);
        BitacoraDAO bitacoraDAO = new BitacoraDAO(conexionBD);

        ServicioAutenticacionCore servicioAuth = new ServicioAutenticacionCore(
                usuarioDAO, tokenRevocadoDAO, new AlmacenDesafiosMFA(),
                new ControlIntentosLogin(), bitacoraDAO);
        ServicioOrdenesServidor servicioOrdenes = new ServicioOrdenesServidor(
                ordenDAO, usuarioDAO, bitacoraDAO);
        ServicioBitacoraCore servicioBitacora = new ServicioBitacoraCore(bitacoraDAO);

        this.enrutadorCore = new EnrutadorCore(
                almacenLlaves, servicioAuth, servicioOrdenes, servicioBitacora);
    }

    private static String leerEnvRequerida(String nombre) {
        String valor = System.getenv(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException("Falta la variable de entorno obligatoria: " + nombre);
        }
        return valor.trim();
    }

    public void iniciar() throws IOException {
        this.poolHilos = Executors.newFixedThreadPool(TAMANO_POOL_HILOS);

        InetAddress direccionLocal = InetAddress.getByName(hostBind);
        this.serverSocket = new ServerSocket(puerto, BACKLOG_CONEXIONES, direccionLocal);
        this.ejecutando = true;

        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                detener();
            }
        }, "core-shutdown"));

        System.out.println("[Core] Escuchando internamente en " + hostBind + ":" + puerto
                + " (M2M HMAC + Cifrado Híbrido + Auth/RBAC)...");

        while (ejecutando) {
            try {
                Socket socketEntrante = serverSocket.accept();
                poolHilos.execute(new ManejadorProxyServer(
                        socketEntrante, accessKeyEsperado, enrutadorCore));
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

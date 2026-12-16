package securevault.cliente2.red;

/**
 * Contrato de constantes compartidas de SecureVault2.
 *
 * @author endri
 */
public final class Constantes {

    private Constantes() {

    }

    //Puertos
    public static final String HOST_LOCAL = "127.0.0.1";
    public static final int PUERTO_PROXY = 8443;
    public static final int PUERTO_SERVER = 9090;

    // --- Límites anti DoS para sockets 
    public static final int MAX_TRAMA_BYTES = 5 * 1024 * 1024; // 5 MB máximo por trama
    public static final int TIMEOUT_SOCKET_MS = 15000;         // 15 segundos máximo de espera

    // --- Nombres de variables de entorno
    public static final String ENV_ACCESS_KEY_ID = "SV_ACCESS_KEY_ID";
    public static final String ENV_PSK_SECRET = "SV_PSK_SECRET";
    public static final String ENV_DB_USER = "SV_DB_USER";
    public static final String ENV_DB_PASS = "SV_DB_PASS";
    public static final String ENV_AES_STORAGE_KEY = "SV_AES_STORAGE_KEY";
    public static final String ENV_TOKEN_SECRET = "SV_TOKEN_SECRET";

    // --- Catálogo fijo de acciones ---
    public static final String ACCION_GET_PUBLIC_KEY = "GET_PUBLIC_KEY";
    public static final String ACCION_LOGIN = "LOGIN";
    public static final String ACCION_VERIFY_MFA = "VERIFY_MFA";
    public static final String ACCION_CREAR_ORDEN = "CREAR_ORDEN";
    public static final String ACCION_LISTAR_ORDENES = "LISTAR_ORDENES";
    public static final String ACCION_AUTORIZAR_ORDEN = "AUTORIZAR_ORDEN";
    public static final String ACCION_RECHAZAR_ORDEN = "RECHAZAR_ORDEN";
    public static final String ACCION_CONSULTAR_BITACORA = "CONSULTAR_BITACORA";
    public static final String ACCION_AUDITAR_BITACORA = "AUDITAR_BITACORA";
    public static final String ACCION_LOGOUT = "LOGOUT";
}

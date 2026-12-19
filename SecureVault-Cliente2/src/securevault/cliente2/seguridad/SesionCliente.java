package securevault.cliente2.seguridad;

import java.util.Arrays;

/**
 * Sesión autenticada en el cliente JavaFX; resguarda el token en {@code char[]} y lo limpia al cerrar.
 */
public final class SesionCliente implements AutoCloseable {

    private char[] tokenChars;
    private final int idUsuario;
    private final String username;
    private final String rol;
    private final long expiraEnMs;
    private boolean activa;

    public SesionCliente(char[] tokenChars, int idUsuario, String username, String rol, long expiraEnMs) {
        if (tokenChars == null || tokenChars.length == 0) {
            throw new IllegalArgumentException("El token de sesión no puede estar vacío.");
        }
        this.tokenChars = Arrays.copyOf(tokenChars, tokenChars.length);
        this.idUsuario = idUsuario;
        this.username = username;
        this.rol = rol;
        this.expiraEnMs = expiraEnMs;
        this.activa = true;
    }

    public synchronized char[] copiarTokenChars() {
        if (!activa || tokenChars == null) {
            throw new IllegalStateException("La sesión ya fue cerrada.");
        }
        return Arrays.copyOf(tokenChars, tokenChars.length);
    }

    public int getIdUsuario() {
        return idUsuario;
    }

    public String getUsername() {
        return username;
    }

    public String getRol() {
        return rol;
    }

    public long getExpiraEnMs() {
        return expiraEnMs;
    }

    public synchronized boolean isActiva() {
        return activa;
    }

    public synchronized void cerrar() {
        if (tokenChars != null) {
            Arrays.fill(tokenChars, '\0');
            tokenChars = null;
        }
        activa = false;
    }

    @Override
    public void close() {
        cerrar();
    }
}
